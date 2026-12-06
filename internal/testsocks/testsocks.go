// Package testsocks is a fake SOCKS5 proxy for tests. Every CONNECT is
// routed to a single fixed target, and each username seen is recorded so
// tests can check that circuit identities were actually rotated.
package testsocks

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type Server struct {
	ln     net.Listener
	target string

	// NotTor makes the server stop answering HTTP probes the way Tor does.
	NotTor atomic.Bool

	mu    sync.Mutex
	users map[string]int
	hosts []string
	conns map[net.Conn]struct{}
}

// Start listens on a random loopback port and forwards to target.
func Start(target string) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{ln: ln, target: target, users: map[string]int{}, conns: map[net.Conn]struct{}{}}
	go s.serve()
	return s, nil
}

func (s *Server) Addr() string { return s.ln.Addr().String() }

// Identities returns how many distinct usernames connected.
func (s *Server) Identities() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users)
}

// Hosts returns every destination host requested, in order.
func (s *Server) Hosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hosts...)
}

func (s *Server) Close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
}

func (s *Server) track(c net.Conn, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if on {
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	s.track(c, true)
	defer s.track(c, false)
	defer c.Close()

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	if hdr[0] == 'G' { // an HTTP request, as sent by torclient.CheckIsTor
		// Read the whole request first, as Tor does. Closing with unread
		// data makes Windows reset the connection, which can discard the
		// reply before the client reads it.
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var req []byte
		buf := make([]byte, 256)
		for !bytes.Contains(req, []byte("\r\n\r\n")) && len(req) < 4096 {
			n, err := c.Read(buf)
			req = append(req, buf[:n]...)
			if err != nil {
				break
			}
		}
		if !s.NotTor.Load() {
			_, _ = io.WriteString(c, "HTTP/1.0 501 Tor is not an HTTP Proxy\r\n\r\n")
		}
		return
	}
	if hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	ok := false
	for _, m := range methods {
		ok = ok || m == 2
	}
	if !ok {
		_, _ = c.Write([]byte{5, 0xFF})
		return
	}
	_, _ = c.Write([]byte{5, 2})

	// RFC 1929 auth.
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 1 {
		return
	}
	user := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, user); err != nil {
		return
	}
	var pl [1]byte
	if _, err := io.ReadFull(c, pl[:]); err != nil {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, pl[0])); err != nil {
		return
	}
	_, _ = c.Write([]byte{1, 0})

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		return
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		return
	}

	s.mu.Lock()
	s.users[string(user)]++
	s.hosts = append(s.hosts, host)
	s.mu.Unlock()

	up, err := net.Dial("tcp", s.target)
	if err != nil {
		_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	s.track(up, true)
	defer s.track(up, false)
	defer up.Close()
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}
