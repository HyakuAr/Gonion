package socks5

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"gonion/internal/testsocks"
)

type scripted struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (s *scripted) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *scripted) Write(p []byte) (int, error) { return s.w.Write(p) }

func newScripted(replies ...[]byte) *scripted {
	return &scripted{r: bytes.NewReader(bytes.Join(replies, nil))}
}

var (
	okMethod = []byte{5, 2}
	okAuth   = []byte{1, 0}
	okIPv4   = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
)

func mustReqs(t *testing.T, addr string) (auth, conn []byte) {
	t.Helper()
	a, err := buildAuthRequest("user", "pass")
	if err != nil {
		t.Fatal(err)
	}
	c, err := buildConnectRequest(addr)
	if err != nil {
		t.Fatal(err)
	}
	return a, c
}

func TestHandshakeSendsExactBytes(t *testing.T) {
	auth, conn := mustReqs(t, "abc.onion:80")
	s := newScripted(okMethod, okAuth, okIPv4)
	if err := handshake(s, auth, conn); err != nil {
		t.Fatal(err)
	}
	want := []byte{5, 1, 2, 1, 4, 'u', 's', 'e', 'r', 4, 'p', 'a', 's', 's',
		5, 1, 0, 3, 9, 'a', 'b', 'c', '.', 'o', 'n', 'i', 'o', 'n', 0, 80}
	if !bytes.Equal(s.w.Bytes(), want) {
		t.Fatalf("wire bytes\n got %v\nwant %v", s.w.Bytes(), want)
	}
	if s.r.Len() != 0 {
		t.Fatalf("left %d unread reply bytes", s.r.Len())
	}
}

func TestHandshakeDomainBoundAddress(t *testing.T) {
	auth, conn := mustReqs(t, "x.onion:443")
	s := newScripted(okMethod, okAuth, []byte{5, 0, 0, 3, 3, 'a', 'b', 'c', 1, 187})
	if err := handshake(s, auth, conn); err != nil {
		t.Fatal(err)
	}
	if s.r.Len() != 0 {
		t.Fatal("bound address not fully consumed")
	}
}

func TestHandshakeFailures(t *testing.T) {
	auth, conn := mustReqs(t, "x.onion:80")
	cases := map[string][][]byte{
		"no acceptable method": {{5, 0xFF}},
		"no-auth chosen":       {{5, 0}},
		"socks4 reply":         {{4, 2}},
		"auth rejected":        {okMethod, {1, 1}},
		"truncated reply":      {okMethod, okAuth, {5, 0, 0}},
		"bad bound atyp":       {okMethod, okAuth, {5, 0, 0, 9}},
		"truncated bound":      {okMethod, okAuth, {5, 0, 0, 1, 0, 0}},
		"empty":                {},
	}
	for name, replies := range cases {
		t.Run(name, func(t *testing.T) {
			if err := handshake(newScripted(replies...), auth, conn); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestReplyErrorClassification(t *testing.T) {
	auth, conn := mustReqs(t, "x.onion:80")
	for code, permanent := range map[byte]bool{0x01: false, 0x04: false, 0xF0: false, 0xF2: false, 0xF6: true, 0xF4: true, 0x08: true} {
		err := handshake(newScripted(okMethod, okAuth, []byte{5, code, 0, 1}), auth, conn)
		var re *ReplyError
		if !errors.As(err, &re) || re.Code != code {
			t.Fatalf("code %x: got %v", code, err)
		}
		if re.Permanent() != permanent {
			t.Fatalf("code %x: permanent=%v want %v", code, re.Permanent(), permanent)
		}
	}
}

func TestBuildConnectRequest(t *testing.T) {
	good := map[string][]byte{
		"1.2.3.4:80":   {5, 1, 0, 1, 1, 2, 3, 4, 0, 80},
		"[::1]:443":    {5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187},
		"a-b_c.d:8080": {5, 1, 0, 3, 7, 'a', '-', 'b', '_', 'c', '.', 'd', 0x1f, 0x90},
	}
	for addr, want := range good {
		got, err := buildConnectRequest(addr)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: got %v %v", addr, got, err)
		}
	}
	long := make([]byte, 256)
	for i := range long {
		long[i] = 'a'
	}
	bad := []string{"nohost", "x.onion:0", "x.onion:65536", "x.onion:-1", ":80",
		"bad host:80", "evil\r\n.onion:80", "fe80::1%eth0:80", "ünï.onion:80", string(long) + ":80"}
	for _, addr := range bad {
		if _, err := buildConnectRequest(addr); err == nil {
			t.Fatalf("%q: expected error", addr)
		}
	}
}

func TestAuthFieldBounds(t *testing.T) {
	if _, err := buildAuthRequest("", "p"); err == nil {
		t.Fatal("empty user accepted")
	}
	if _, err := buildAuthRequest("u", string(make([]byte, 256))); err == nil {
		t.Fatal("oversized password accepted")
	}
}

func TestDialThroughFakeProxy(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err == nil {
			_, _ = io.Copy(c, c)
			c.Close()
		}
	}()
	proxy, err := testsocks.Start(echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	d := &Dialer{ProxyAddr: proxy.Addr(), Username: "id1", Password: "pw", Timeout: 5 * time.Second}
	c, err := d.DialContext(context.Background(), "tcp", "example.onion:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo got %q %v", buf, err)
	}
	if h := proxy.Hosts(); len(h) != 1 || h[0] != "example.onion" {
		t.Fatalf("proxy saw hosts %v", h)
	}
}

func TestDialTimesOutOnSilentProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(3 * time.Second)
			c.Close()
		}
	}()
	d := &Dialer{ProxyAddr: ln.Addr().String(), Username: "u", Password: "p", Timeout: 200 * time.Millisecond}
	start := time.Now()
	if _, err := d.DialContext(context.Background(), "tcp", "x.onion:80"); err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("handshake was not bounded by Timeout")
	}
}

func FuzzHandshake(f *testing.F) {
	f.Add([]byte{5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{5, 2, 1, 0, 5, 0, 0, 3, 255})
	f.Fuzz(func(t *testing.T, reply []byte) {
		auth, _ := buildAuthRequest("u", "p")
		conn, _ := buildConnectRequest("x.onion:80")
		_ = handshake(newScripted(reply), auth, conn) // must never panic
	})
}
