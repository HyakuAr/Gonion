// Package torclient builds HTTP clients whose every connection goes
// through Tor's SOCKS port with a fresh random identity, so each client
// gets its own circuit (Tor's IsolateSOCKSAuth).
//
// Hardening, compared with a default net/http client:
//   - Proxy is nil, so HTTP_PROXY and similar environment variables cannot
//     reroute traffic around Tor.
//   - Dialing goes through our SOCKS5 dialer, which never resolves DNS
//     locally.
//   - Redirects are refused unless asked for. Even then only same-host
//     redirects are allowed, and https never downgrades to http.
//   - Transparent decompression is off: bodies are stored byte for byte.
//   - Response header size and every phase of a request are bounded.
//
// Fingerprint: requests carry Tor Browser's navigation headers. Plain
// http:// requests (most onion services) are written by our own HTTP/1.1
// code in Firefox's header order, so with no TLS involved they read like
// Tor Browser's. https:// uses HTTP/2 when the server offers it, as
// Firefox does, but the TLS handshake and HTTP/2 framing are Go's own and
// can still be told apart from Tor Browser; matching those would need a
// third-party TLS library, which gonion does not use.
package torclient

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"gonion/internal/socks5"
)

// TorBrowserUA is the User-Agent Tor Browser sends on every platform.
const TorBrowserUA = "Mozilla/5.0 (Windows NT 10.0; rv:140.0) Gecko/20100101 Firefox/140.0"

const maxRedirects = 5

type Config struct {
	SocksAddr       string
	Timeout         time.Duration // connect + SOCKS + TLS + response headers
	FollowRedirects bool
	UserAgent       string
	Extra           http.Header // validated user headers (see AddHeader)
	// IdentityEncoding asks servers not to compress. It is set for a
	// download whose server compressed the file, since byte ranges of a
	// compressed stream cannot be stitched into the original file.
	IdentityEncoding bool
}

// Client is an HTTP client bound to one Tor circuit identity.
type Client struct {
	HTTP  *http.Client
	cfg   *Config
	tr    *http.Transport
	plain *h1Transport
}

// byScheme sends http:// through our HTTP/1.1 writer and everything else
// through the standard transport (TLS, HTTP/2).
type byScheme struct {
	plain *h1Transport
	tls   *http.Transport
}

func (b byScheme) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "http" {
		return b.plain.RoundTrip(req)
	}
	return b.tls.RoundTrip(req)
}

func randomToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// NewClient returns a client with a brand-new random SOCKS identity.
func (c *Config) NewClient() (*Client, error) {
	user, err := randomToken()
	if err != nil {
		return nil, err
	}
	pass, err := randomToken()
	if err != nil {
		return nil, err
	}
	d := &socks5.Dialer{ProxyAddr: c.SocksAddr, Username: user, Password: pass, Timeout: c.Timeout}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   c.Timeout,
		ResponseHeaderTimeout: c.Timeout,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
		Protocols:             protocols,
		// Firefox's values for the two HTTP/2 settings Go lets us choose
		// that do not cost speed.
		HTTP2: &http.HTTP2Config{
			MaxDecoderHeaderTableSize: 65536,
			MaxReadFrameSize:          16384,
		},
		MaxIdleConns:           1,
		MaxIdleConnsPerHost:    1,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	plain := &h1Transport{
		dial:           d.DialContext,
		headerTimeout:  c.Timeout,
		maxHeaderBytes: 64 << 10,
		idleTimeout:    30 * time.Second,
	}
	return &Client{
		HTTP:  &http.Client{Transport: byScheme{plain: plain, tls: tr}, CheckRedirect: redirectPolicy(c.FollowRedirects)},
		cfg:   c,
		tr:    tr,
		plain: plain,
	}, nil
}

// Close drops pooled connections, ending use of this circuit identity.
func (c *Client) Close() {
	c.tr.CloseIdleConnections()
	c.plain.CloseIdleConnections()
}

// secureContext reports whether Tor Browser treats the URL as a secure
// context: https, and onion services even over plain http.
func secureContext(u *url.URL) bool {
	return u.Scheme == "https" || strings.HasSuffix(strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), ".onion")
}

// NewRequest builds a GET request with our standard and user headers.
func (c *Client) NewRequest(ctx context.Context, url string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	ua := c.cfg.UserAgent
	if ua == "" {
		ua = TorBrowserUA
	}
	// The headers Tor Browser sends when a link to a file is opened.
	secure := secureContext(req.URL)
	h := req.Header
	h.Set("User-Agent", ua)
	h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	h.Set("Accept-Language", "en-US,en;q=0.5")
	switch {
	case c.cfg.IdentityEncoding:
		h.Set("Accept-Encoding", "identity")
	case secure:
		h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	default:
		h.Set("Accept-Encoding", "gzip, deflate")
	}
	h.Set("Upgrade-Insecure-Requests", "1")
	if secure {
		h.Set("Sec-Fetch-Dest", "document")
		h.Set("Sec-Fetch-Mode", "navigate")
		h.Set("Sec-Fetch-Site", "none")
		h.Set("Sec-Fetch-User", "?1")
	}
	h.Set("Priority", "u=0, i")
	// User headers replace ours rather than adding a second copy.
	for k, vs := range c.cfg.Extra {
		h[k] = slices.Clone(vs)
	}
	return req, nil
}

func redirectPolicy(follow bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if !follow {
			return http.ErrUseLastResponse
		}
		if len(via) >= maxRedirects {
			return errors.New("too many redirects")
		}
		origin := via[0].URL
		if !strings.EqualFold(req.URL.Hostname(), origin.Hostname()) {
			return fmt.Errorf("refusing cross-host redirect to %q", req.URL.Host)
		}
		if origin.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("refusing https to http downgrade redirect")
		}
		return nil
	}
}

// ValidateSocksAddr requires host:port with an IP literal or "localhost".
// Unless allowRemote is set the host must be loopback, since traffic to a
// remote SOCKS port crosses the network unencrypted and unanonymised.
func ValidateSocksAddr(addr string, allowRemote bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("bad SOCKS address %q: %w", addr, err)
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return fmt.Errorf("bad SOCKS port %q", port)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("SOCKS host must be an IP address or localhost (a hostname would need a local DNS lookup)")
	}
	if !ip.IsLoopback() && !allowRemote {
		return fmt.Errorf("SOCKS proxy %s is not on loopback; pass --allow-remote-socks if you really mean it", addr)
	}
	return nil
}

// Headers we set and verify ourselves; letting a user override them would
// break range validation or the transport's framing.
var reservedHeaders = map[string]bool{
	"Host": true, "Range": true, "If-Range": true, "Content-Length": true,
	"Transfer-Encoding": true, "Connection": true, "Accept-Encoding": true,
	"Te": true, "Trailer": true, "Upgrade": true, "Proxy-Authorization": true,
	"Proxy-Connection": true, "Keep-Alive": true, "Expect": true,
}

func isTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// ValidHeaderValue rejects CR, LF, NUL and other control bytes (except
// tab), which blocks header injection and request smuggling.
func ValidHeaderValue(v string) bool {
	if len(v) > 8<<10 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// AddHeader validates a "Name: value" string and adds it to h.
func AddHeader(h http.Header, raw string) error {
	name, value, ok := strings.Cut(raw, ":")
	if !ok {
		return fmt.Errorf("header %q must look like \"Name: value\"", raw)
	}
	name = strings.TrimSpace(name)
	value = strings.TrimSpace(value)
	if name == "" || len(name) > 256 {
		return errors.New("header name is empty or too long")
	}
	for i := 0; i < len(name); i++ {
		if !isTokenChar(name[i]) {
			return fmt.Errorf("header name %q contains an invalid character", name)
		}
	}
	if !ValidHeaderValue(value) {
		return fmt.Errorf("header %q has an invalid value (control characters?)", name)
	}
	canon := http.CanonicalHeaderKey(name)
	if reservedHeaders[canon] {
		return fmt.Errorf("header %q is managed by gonion and cannot be overridden", canon)
	}
	if canon == "User-Agent" {
		return errors.New("use --user-agent to set the User-Agent")
	}
	h.Add(canon, value)
	return nil
}

// AddCookie validates a cookie string and folds it into one Cookie header.
func AddCookie(h http.Header, cookie string) error {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" || !ValidHeaderValue(cookie) {
		return errors.New("cookie is empty or contains control characters")
	}
	if prev := h.Get("Cookie"); prev != "" {
		cookie = prev + "; " + cookie
	}
	h.Set("Cookie", cookie)
	return nil
}
