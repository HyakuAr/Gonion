package torclient

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"gonion/internal/testsocks"
)

// rawServer answers every request on a connection with a fixed body and
// records the raw request text.
func rawServer(t *testing.T, reqs chan<- string, keepAlive bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					var sb strings.Builder
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						sb.WriteString(line)
						if line == "\r\n" {
							break
						}
					}
					reqs <- sb.String()
					hdr := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
					if !keepAlive {
						hdr += "Connection: close\r\n"
					}
					io.WriteString(c, hdr+"\r\nok")
					if !keepAlive {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func fetchOK(t *testing.T, cl *Client, url string) {
	t.Helper()
	req, err := cl.NewRequest(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cl.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("got %d %q", resp.StatusCode, b)
	}
}

// Plain-HTTP requests must carry Tor Browser's header set in Firefox's
// order, user headers replacing ours, and reuse one connection.
func TestPlainHTTPHeaderOrderAndReuse(t *testing.T) {
	reqs := make(chan string, 4)
	proxy, err := testsocks.Start(rawServer(t, reqs, true))
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	extra := http.Header{}
	if err := AddHeader(extra, "Accept-Language: de"); err != nil {
		t.Fatal(err)
	}
	if err := AddHeader(extra, "X-Token: abc"); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{SocksAddr: proxy.Addr(), Timeout: 5 * time.Second, Extra: extra}
	cl, err := cfg.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	fetchOK(t, cl, "http://abcdef.onion:80/a?b=1")
	want := "GET /a?b=1 HTTP/1.1\r\n" +
		"Host: abcdef.onion\r\n" +
		"User-Agent: " + TorBrowserUA + "\r\n" +
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n" +
		"Accept-Language: de\r\n" +
		"Accept-Encoding: gzip, deflate, br, zstd\r\n" +
		"Connection: keep-alive\r\n" +
		"Upgrade-Insecure-Requests: 1\r\n" +
		"Sec-Fetch-Dest: document\r\n" +
		"Sec-Fetch-Mode: navigate\r\n" +
		"Sec-Fetch-Site: none\r\n" +
		"Sec-Fetch-User: ?1\r\n" +
		"X-Token: abc\r\n" +
		"Priority: u=0, i\r\n\r\n"
	if got := <-reqs; got != want {
		t.Fatalf("request differs:\n got: %q\nwant: %q", got, want)
	}

	fetchOK(t, cl, "http://abcdef.onion/again")
	<-reqs
	if n := len(proxy.Hosts()); n != 1 {
		t.Fatalf("keep-alive connection not reused: %d connections", n)
	}
}

// A clearnet http:// URL is not a secure context: no Sec-Fetch headers and
// the shorter Accept-Encoding, as in Firefox. Connection: close is obeyed.
func TestPlainHTTPClearnetAndClose(t *testing.T) {
	reqs := make(chan string, 4)
	proxy, err := testsocks.Start(rawServer(t, reqs, false))
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	cl, _ := (&Config{SocksAddr: proxy.Addr(), Timeout: 5 * time.Second}).NewClient()
	defer cl.Close()
	fetchOK(t, cl, "http://example.com/x")
	got := <-reqs
	if strings.Contains(got, "Sec-Fetch") || !strings.Contains(got, "Accept-Encoding: gzip, deflate\r\n") {
		t.Fatalf("clearnet request: %q", got)
	}
	fetchOK(t, cl, "http://example.com/y")
	<-reqs
	if n := len(proxy.Hosts()); n != 2 {
		t.Fatalf("closed connection was reused: %d connections", n)
	}
}

func TestWriteRequestRejectsInjection(t *testing.T) {
	req, _ := http.NewRequest("GET", "http://abcdef.onion/", nil)
	req.Header["X-Bad"] = []string{"a\r\nInjected: 1"}
	if _, err := writeRequest(req); err == nil {
		t.Fatal("CRLF in a header value accepted")
	}
	req.Header = http.Header{"Bad Name": {"x"}}
	if _, err := writeRequest(req); err == nil {
		t.Fatal("invalid header name accepted")
	}
}

func TestHeaderBudget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 OK\r\nX-Big: "+strings.Repeat("a", 200<<10)+"\r\n\r\n")
	}()
	proxy, err := testsocks.Start(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	cl, _ := (&Config{SocksAddr: proxy.Addr(), Timeout: 5 * time.Second}).NewClient()
	defer cl.Close()
	req, _ := cl.NewRequest(context.Background(), "http://abcdef.onion/")
	if _, err := cl.HTTP.Do(req); err == nil {
		t.Fatal("oversized response headers accepted")
	}
}
