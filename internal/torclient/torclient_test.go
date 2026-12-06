package torclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gonion/internal/testsocks"
)

func TestValidateSocksAddr(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:9050", "localhost:9150", "[::1]:9050", "127.5.5.5:1"} {
		if err := ValidateSocksAddr(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"10.0.0.1:9050", "tor.example:9050", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "user@127.0.0.1:9050"} {
		if err := ValidateSocksAddr(bad, false); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	if err := ValidateSocksAddr("10.0.0.1:9050", true); err != nil {
		t.Errorf("remote with opt-in: %v", err)
	}
}

func TestAddHeader(t *testing.T) {
	h := http.Header{}
	for _, ok := range []string{"Authorization: Bearer x", "x-key:v", "X-Empty:"} {
		if err := AddHeader(h, ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	if h.Get("X-Key") != "v" {
		t.Fatal("header not canonicalised")
	}
	for _, bad := range []string{"NoColon", ": v", "Bad Name: v", "X: a\r\nInjected: 1", "X: \x00",
		"Range: bytes=0-1", "host: evil", "Transfer-Encoding: chunked", "User-Agent: x", "Proxy-Authorization: x"} {
		if err := AddHeader(http.Header{}, bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	if err := AddCookie(h, "a=1"); err != nil {
		t.Fatal(err)
	}
	if err := AddCookie(h, "b=2"); err != nil {
		t.Fatal(err)
	}
	if h.Get("Cookie") != "a=1; b=2" {
		t.Fatalf("cookie %q", h.Get("Cookie"))
	}
	if AddCookie(h, "c=3\nX: y") == nil {
		t.Fatal("cookie injection accepted")
	}
}

func TestRandomIdentitiesDiffer(t *testing.T) {
	a, _ := randomToken()
	b, _ := randomToken()
	if a == b || len(a) != 32 {
		t.Fatalf("weak identity: %q %q", a, b)
	}
}

// Requests must go through SOCKS with the hostname unresolved, carry our
// headers, and not follow redirects by default.
func TestClientThroughSocks(t *testing.T) {
	var gotUA, gotAE string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "http://elsewhere.example/", http.StatusFound)
			return
		}
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		gotUA, gotAE = r.Header.Get("User-Agent"), r.Header.Get("Accept-Encoding")
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	proxy, err := testsocks.Start(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1") // must be ignored

	cfg := &Config{SocksAddr: proxy.Addr(), Timeout: 5 * time.Second}
	get := func(cfg *Config, path string) *http.Response {
		cl, err := cfg.NewClient()
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		req, _ := cl.NewRequest(context.Background(), "http://abcdef.onion"+path)
		resp, err := cl.HTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	if r := get(cfg, "/ok"); r.StatusCode != 200 {
		t.Fatalf("status %d", r.StatusCode)
	}
	if gotUA != TorBrowserUA || gotAE != "gzip, deflate, br, zstd" {
		t.Fatalf("headers UA=%q AE=%q", gotUA, gotAE)
	}
	if h := proxy.Hosts(); len(h) == 0 || h[0] != "abcdef.onion" {
		t.Fatalf("hostname was not passed unresolved: %v", h)
	}
	if r := get(cfg, "/redir"); r.StatusCode != http.StatusFound {
		t.Fatalf("redirect followed by default: %d", r.StatusCode)
	}

	follow := &Config{SocksAddr: proxy.Addr(), Timeout: 5 * time.Second, FollowRedirects: true}
	if r := get(follow, "/same"); r.StatusCode != 200 {
		t.Fatalf("same-host redirect not followed: %d", r.StatusCode)
	}
	cl, _ := follow.NewClient()
	req, _ := cl.NewRequest(context.Background(), "http://abcdef.onion/redir")
	if _, err := cl.HTTP.Do(req); err == nil || !strings.Contains(err.Error(), "cross-host") {
		t.Fatalf("cross-host redirect not refused: %v", err)
	}
	if proxy.Identities() < 4 {
		t.Fatalf("clients shared identities: %d", proxy.Identities())
	}
}
