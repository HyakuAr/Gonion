package torclient

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"time"
)

// torHTTPReply is what C Tor writes back when an HTTP request reaches its
// SOCKS port.
const torHTTPReply = "Tor is not an HTTP Proxy"

// CheckIsTor confirms the SOCKS port is Tor, purely locally: it sends one
// plain HTTP request to the port, and real Tor answers with "HTTP/1.0 501
// Tor is not an HTTP Proxy". No traffic leaves this machine. Tor may log
// one harmless warning about the request.
func CheckIsTor(ctx context.Context, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("nothing is listening on %s: start Tor first (Tor Browser uses port 9150: --socks 127.0.0.1:9150)", addr)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := io.WriteString(c, "GET / HTTP/1.0\r\n\r\n"); err != nil {
		return fmt.Errorf("could not talk to %s: %w", addr, err)
	}
	reply, _ := io.ReadAll(io.LimitReader(c, 2048)) // a deadline error just ends the read
	if bytes.Contains(reply, []byte(torHTTPReply)) {
		return nil
	}
	return fmt.Errorf("the proxy at %s does not identify as Tor, so gonion refuses to use it (--skip-tor-check overrides this, e.g. for Arti)", addr)
}
