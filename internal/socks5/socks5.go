// Package socks5 is a minimal SOCKS5 client (RFC 1928) that always
// authenticates with username/password (RFC 1929).
//
// Design rules:
//   - Hostnames are sent to the proxy unresolved (ATYP 0x03). This package
//     never performs a DNS lookup for the destination.
//   - Only the username/password method is offered. Tor uses the credentials
//     to pick a circuit (IsolateSOCKSAuth), so silently falling back to
//     "no auth" would quietly break circuit isolation.
//   - Every read is bounded and every handshake is bounded in time.
package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const (
	socksVersion   = 0x05
	methodUserPass = 0x02
	authVersion    = 0x01
	cmdConnect     = 0x01
	atypIPv4       = 0x01
	atypDomain     = 0x03
	atypIPv6       = 0x04
	maxFieldLen    = 255
)

// ReplyError is a non-success reply from the proxy to a CONNECT request.
// Codes 0xF0-0xF7 are Tor's extended onion-service errors.
type ReplyError struct{ Code byte }

func (e *ReplyError) Error() string { return "socks5: " + replyText(e.Code) }

// Permanent reports whether retrying through another circuit cannot help.
func (e *ReplyError) Permanent() bool {
	switch e.Code {
	case 0x07, 0x08, 0xF1, 0xF4, 0xF5, 0xF6:
		return true
	}
	return false
}

func replyText(code byte) string {
	switch code {
	case 0x01:
		return "general proxy failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	case 0xF0:
		return "onion service descriptor not found (service offline?)"
	case 0xF1:
		return "onion service descriptor is invalid"
	case 0xF2:
		return "onion service introduction failed"
	case 0xF3:
		return "onion service rendezvous failed"
	case 0xF4:
		return "onion service requires client authorization"
	case 0xF5:
		return "onion service rejected client authorization"
	case 0xF6:
		return "invalid onion service address"
	case 0xF7:
		return "onion service introduction timed out"
	}
	return fmt.Sprintf("unknown reply code 0x%02x", code)
}

// Dialer connects to destinations through a SOCKS5 proxy.
type Dialer struct {
	ProxyAddr string // host:port of the proxy, e.g. 127.0.0.1:9050
	Username  string // 1..255 bytes
	Password  string // 1..255 bytes
	// Timeout bounds the TCP connect plus the whole SOCKS handshake.
	// Zero means only the context bounds it.
	Timeout time.Duration
}

// DialContext opens a TCP connection to addr (host:port) through the proxy.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("socks5: unsupported network %q", network)
	}
	connectReq, err := buildConnectRequest(addr)
	if err != nil {
		return nil, err
	}
	authReq, err := buildAuthRequest(d.Username, d.Password)
	if err != nil {
		return nil, err
	}

	if d.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}

	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", d.ProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: cannot reach proxy %s: %w", d.ProxyAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// If the context ends mid-handshake, unblock any pending I/O.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })

	herr := handshake(conn, authReq, connectReq)
	if !stop() {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: handshake aborted: %w", context.Cause(ctx))
	}
	if herr != nil {
		_ = conn.Close()
		return nil, herr
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: %w", err)
	}
	return conn, nil
}

func buildAuthRequest(user, pass string) ([]byte, error) {
	if len(user) == 0 || len(user) > maxFieldLen {
		return nil, errors.New("socks5: username must be 1..255 bytes")
	}
	if len(pass) == 0 || len(pass) > maxFieldLen {
		return nil, errors.New("socks5: password must be 1..255 bytes")
	}
	req := make([]byte, 0, 3+len(user)+len(pass))
	req = append(req, authVersion, byte(len(user)))
	req = append(req, user...)
	req = append(req, byte(len(pass)))
	req = append(req, pass...)
	return req, nil
}

// buildConnectRequest encodes a CONNECT for addr without resolving it.
func buildConnectRequest(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("socks5: bad destination %q: %w", addr, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("socks5: bad destination port %q", portStr)
	}

	req := []byte{socksVersion, cmdConnect, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, atypIPv4)
			req = append(req, ip4...)
		} else {
			req = append(req, atypIPv6)
			req = append(req, ip.To16()...)
		}
	} else {
		if !validHostname(host) {
			return nil, fmt.Errorf("socks5: refusing invalid hostname %q", host)
		}
		req = append(req, atypDomain, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	return req, nil
}

// validHostname accepts only ASCII LDH names (plus '_'), 1..255 bytes.
// Go's HTTP stack converts IDNs to punycode before dialing, so anything
// outside this set is malformed or hostile.
func validHostname(h string) bool {
	if len(h) == 0 || len(h) > maxFieldLen {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '.', c == '_':
		default:
			return false
		}
	}
	return true
}

func handshake(rw io.ReadWriter, authReq, connectReq []byte) error {
	// Greeting: offer username/password only.
	if _, err := rw.Write([]byte{socksVersion, 1, methodUserPass}); err != nil {
		return fmt.Errorf("socks5: write greeting: %w", err)
	}
	var two [2]byte
	if _, err := io.ReadFull(rw, two[:]); err != nil {
		return fmt.Errorf("socks5: read method reply: %w", err)
	}
	if two[0] != socksVersion {
		return fmt.Errorf("socks5: proxy spoke version 0x%02x, not SOCKS5", two[0])
	}
	if two[1] != methodUserPass {
		return errors.New("socks5: proxy refused username/password auth (required for circuit isolation)")
	}

	if _, err := rw.Write(authReq); err != nil {
		return fmt.Errorf("socks5: write auth: %w", err)
	}
	if _, err := io.ReadFull(rw, two[:]); err != nil {
		return fmt.Errorf("socks5: read auth reply: %w", err)
	}
	if two[0] != authVersion || two[1] != 0x00 {
		return errors.New("socks5: proxy rejected credentials")
	}

	if _, err := rw.Write(connectReq); err != nil {
		return fmt.Errorf("socks5: write connect: %w", err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return fmt.Errorf("socks5: read connect reply: %w", err)
	}
	if hdr[0] != socksVersion {
		return fmt.Errorf("socks5: bad reply version 0x%02x", hdr[0])
	}
	if hdr[1] != 0x00 {
		return &ReplyError{Code: hdr[1]}
	}

	// Discard the bound address; its length depends on the address type.
	var skip int
	switch hdr[3] {
	case atypIPv4:
		skip = 4 + 2
	case atypIPv6:
		skip = 16 + 2
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(rw, l[:]); err != nil {
			return fmt.Errorf("socks5: read bound address: %w", err)
		}
		skip = int(l[0]) + 2
	default:
		return fmt.Errorf("socks5: bad bound address type 0x%02x", hdr[3])
	}
	var buf [maxFieldLen + 2]byte
	if _, err := io.ReadFull(rw, buf[:skip]); err != nil {
		return fmt.Errorf("socks5: read bound address: %w", err)
	}
	return nil
}
