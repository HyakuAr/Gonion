package torclient

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// h1Transport sends plain-HTTP requests (onion services, mostly) itself,
// because net/http always writes headers in alphabetical order. Without
// TLS the request text is the whole fingerprint, so it is written in the
// order Firefox uses. It keeps at most one idle connection: a Client
// belongs to one worker, which sends one request at a time.
type h1Transport struct {
	dial           func(ctx context.Context, network, addr string) (net.Conn, error)
	headerTimeout  time.Duration
	maxHeaderBytes int64
	idleTimeout    time.Duration

	mu        sync.Mutex
	idle      *h1Conn
	idleTimer *time.Timer
}

type h1Conn struct {
	addr   string
	nc     net.Conn
	budget *budgetReader
	br     *bufio.Reader
}

// firefoxOrder is the order Firefox writes request headers in. Headers
// not listed (user extras) go just before Priority, which Firefox sends
// last. Host and Connection are written by the transport itself.
var firefoxOrder = []string{
	"User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
	"Authorization", "Referer", "Connection", "Cookie",
	"Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode",
	"Sec-Fetch-Site", "Sec-Fetch-User", "If-Range", "Range",
}

// Hop-by-hop and framing headers this transport controls; a request that
// carries them gets them dropped, never forwarded.
var h1Skip = map[string]bool{
	"Host": true, "Connection": true, "Proxy-Connection": true, "Keep-Alive": true,
	"Transfer-Encoding": true, "Te": true, "Trailer": true, "Upgrade": true,
	"Content-Length": true, "Expect": true,
}

var errHeaderTooBig = errors.New("server response headers too large")

// budgetReader stops reading after n bytes while n >= 0; n < 0 means no
// limit. It bounds how much a server can make us buffer for headers.
type budgetReader struct {
	r io.Reader
	n int64
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if b.n == 0 {
		return 0, errHeaderTooBig
	}
	if b.n > 0 && int64(len(p)) > b.n {
		p = p[:b.n]
	}
	m, err := b.r.Read(p)
	if b.n > 0 {
		b.n -= int64(m)
	}
	return m, err
}

func h1Addr(u *http.Request) string {
	port := u.URL.Port()
	if port == "" {
		port = "80"
	}
	return net.JoinHostPort(u.URL.Hostname(), port)
}

// writeRequest renders the request line and headers.
func writeRequest(req *http.Request) ([]byte, error) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	host = strings.TrimSuffix(host, ":80") // browsers omit the default port
	if host == "" || !ValidHeaderValue(host) || strings.ContainsAny(host, " \t") {
		return nil, fmt.Errorf("invalid host %q", host)
	}
	uri := req.URL.RequestURI()
	if !ValidHeaderValue(uri) || strings.ContainsAny(uri, " \t") {
		return nil, errors.New("invalid request path")
	}
	var b bytes.Buffer
	b.WriteString("GET " + uri + " HTTP/1.1\r\nHost: " + host + "\r\n")
	put := func(name string) error {
		for _, v := range req.Header[name] {
			if !ValidHeaderValue(v) {
				return fmt.Errorf("header %s has an invalid value", name)
			}
			b.WriteString(name + ": " + v + "\r\n")
		}
		return nil
	}
	known := map[string]bool{"Priority": true}
	for _, k := range firefoxOrder {
		known[k] = true
		if k == "Connection" {
			b.WriteString("Connection: keep-alive\r\n")
			continue
		}
		if err := put(k); err != nil {
			return nil, err
		}
	}
	var extra []string
	for k := range req.Header {
		if !known[k] && !h1Skip[k] {
			for i := 0; i < len(k); i++ {
				if !isTokenChar(k[i]) {
					return nil, fmt.Errorf("invalid header name %q", k)
				}
			}
			extra = append(extra, k)
		}
	}
	slices.Sort(extra)
	for _, k := range extra {
		if err := put(k); err != nil {
			return nil, err
		}
	}
	if err := put("Priority"); err != nil {
		return nil, err
	}
	b.WriteString("\r\n")
	return b.Bytes(), nil
}

func (t *h1Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "http" {
		return nil, fmt.Errorf("plain HTTP transport cannot fetch %s URLs", req.URL.Scheme)
	}
	if req.Method != http.MethodGet || (req.Body != nil && req.Body != http.NoBody) {
		return nil, errors.New("only GET requests without a body are supported")
	}
	head, err := writeRequest(req)
	if err != nil {
		return nil, err
	}
	addr := h1Addr(req)
	ctx := req.Context()
	for try := 0; ; try++ {
		c, reused := t.take(addr)
		if c == nil {
			nc, err := t.dial(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			c = &h1Conn{addr: addr, nc: nc, budget: &budgetReader{r: nc, n: -1}}
			c.br = bufio.NewReaderSize(c.budget, 32<<10)
		}
		resp, err := t.exchange(ctx, req, c, head)
		if err == nil {
			return resp, nil
		}
		_ = c.nc.Close()
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		// A kept-alive connection may have been closed by the server in
		// the meantime. GET is idempotent: retry once on a new one.
		if !reused || try > 0 {
			return nil, err
		}
	}
}

func (t *h1Transport) exchange(ctx context.Context, req *http.Request, c *h1Conn, head []byte) (*http.Response, error) {
	stop := context.AfterFunc(ctx, func() { _ = c.nc.Close() })
	fail := func(err error) (*http.Response, error) {
		stop()
		return nil, err
	}
	if err := c.nc.SetDeadline(time.Now().Add(t.headerTimeout)); err != nil {
		return fail(err)
	}
	if _, err := c.nc.Write(head); err != nil {
		return fail(err)
	}
	c.budget.n = t.maxHeaderBytes
	var resp *http.Response
	for {
		r, err := http.ReadResponse(c.br, req)
		if err != nil {
			return fail(err)
		}
		if r.StatusCode >= 100 && r.StatusCode < 200 {
			if r.StatusCode == http.StatusSwitchingProtocols {
				return fail(errors.New("server tried to switch protocols"))
			}
			continue // informational response: the real one follows
		}
		resp = r
		break
	}
	c.budget.n = -1
	if err := c.nc.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	resp.Body = &h1Body{rc: resp.Body, t: t, c: c, stop: stop, keep: !resp.Close}
	return resp, nil
}

// h1Body hands the connection back for reuse only when the body was read
// to its end. Otherwise the connection is closed: the rest of a large
// range is never drained just to keep a connection.
type h1Body struct {
	rc   io.ReadCloser
	t    *h1Transport
	c    *h1Conn
	stop func() bool
	keep bool
	eof  atomic.Bool
	once sync.Once
}

func (b *h1Body) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if err == io.EOF {
		b.eof.Store(true)
	}
	return n, err
}

func (b *h1Body) Close() error {
	b.once.Do(func() {
		live := b.stop()
		if live && b.keep && b.eof.Load() && b.c.br.Buffered() == 0 {
			_ = b.rc.Close()
			b.t.put(b.c)
			return
		}
		// Close the connection first: closing an unfinished body would
		// otherwise read the rest of it.
		_ = b.c.nc.Close()
		_ = b.rc.Close()
	})
	return nil
}

func (t *h1Transport) take(addr string) (*h1Conn, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.idle
	if c == nil {
		return nil, false
	}
	t.idle = nil
	if t.idleTimer != nil {
		t.idleTimer.Stop()
	}
	if c.addr != addr {
		_ = c.nc.Close()
		return nil, false
	}
	return c, true
}

func (t *h1Transport) put(c *h1Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.idle != nil {
		_ = t.idle.nc.Close()
	}
	t.idle = c
	if t.idleTimer != nil {
		t.idleTimer.Stop()
	}
	t.idleTimer = time.AfterFunc(t.idleTimeout, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.idle == c {
			_ = c.nc.Close()
			t.idle = nil
		}
	})
}

// CloseIdleConnections drops the kept-alive connection, if any.
func (t *h1Transport) CloseIdleConnections() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.idle != nil {
		_ = t.idle.nc.Close()
		t.idle = nil
	}
	if t.idleTimer != nil {
		t.idleTimer.Stop()
	}
}
