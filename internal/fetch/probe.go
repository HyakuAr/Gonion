package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"gonion/internal/httprange"
	"gonion/internal/torclient"
)

// Options are shared by the probe, the ranged engine and the stream path.
type Options struct {
	Client  *torclient.Config
	Workers int
	Retries int           // attempts per request or unit, at least 1
	Stall   time.Duration // abort a transfer when no byte arrives for this long
	Logf    func(format string, args ...any)
}

func (o *Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// Target is what the probe learned about the remote file.
type Target struct {
	URL         string // URL to fetch (after any allowed redirect)
	Size        int64  // -1 if unknown
	Ranges      bool
	ETag        string // strong ETag, "" if none
	ContentType string

	// Live holds a full 200 response when the server ignored our range
	// probe; streaming it avoids requesting the file twice.
	Live       *http.Response
	liveClient *torclient.Client
}

// Close releases a held live response, if any.
func (t *Target) Close() {
	if t.Live != nil {
		_ = t.Live.Body.Close()
		t.Live = nil
	}
	if t.liveClient != nil {
		t.liveClient.Close()
		t.liveClient = nil
	}
}

// strongETag returns v if it is a well-formed strong entity tag
// (RFC 9110 §8.8.3), otherwise "". Weak tags cannot be used with If-Range.
func strongETag(v string) string {
	if len(v) < 2 || len(v) > 256 || v[0] != '"' || v[len(v)-1] != '"' {
		return ""
	}
	for i := 1; i < len(v)-1; i++ {
		c := v[i]
		if c == '"' || c < 0x21 || c == 0x7f {
			return ""
		}
	}
	return v
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// statusError classifies an unexpected status. Server-controlled text is
// only ever printed %q-quoted, so it cannot inject terminal escapes.
func statusError(resp *http.Response) error {
	code := resp.StatusCode
	switch {
	case code >= 300 && code < 400:
		return permanent(fmt.Errorf("server redirected (HTTP %d) to %q; use --follow-redirects to allow same-host redirects",
			code, truncate(resp.Header.Get("Location"), 200)))
	case code == 400, code == 401, code == 403, code == 404, code == 405, code == 410, code == 451, code == 501:
		return permanent(fmt.Errorf("server refused the request: HTTP %d %s", code, http.StatusText(code)))
	}
	return fmt.Errorf("unexpected HTTP %d %s", code, http.StatusText(code))
}

func probeOnce(ctx context.Context, cl *torclient.Client, url string) (*Target, error) {
	req, err := cl.NewRequest(ctx, url)
	if err != nil {
		return nil, permanent(err)
	}
	req.Header.Set("Range", "bytes=0-0")
	resp, err := cl.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	t := &Target{URL: resp.Request.URL.String(), Size: -1, ContentType: resp.Header.Get("Content-Type")}

	switch resp.StatusCode {
	case http.StatusPartialContent:
		defer drain(resp)
		cr, err := httprange.Parse(resp.Header.Get("Content-Range"))
		if err != nil {
			return nil, fmt.Errorf("range probe: %w", err)
		}
		if cr.First != 0 || cr.Last != 0 || cr.Total < 1 {
			return nil, permanent(errors.New("server answered the range probe with an unusable Content-Range"))
		}
		t.Size, t.Ranges, t.ETag = cr.Total, true, strongETag(resp.Header.Get("ETag"))
		return t, nil
	case http.StatusOK:
		t.Size = resp.ContentLength
		t.Live = resp
		return t, nil
	case http.StatusRequestedRangeNotSatisfiable:
		defer drain(resp)
		if cr, err := httprange.Parse(resp.Header.Get("Content-Range")); err == nil && cr.First == -1 && cr.Total == 0 {
			t.Size = 0
			return t, nil
		}
		return nil, permanent(errors.New("server rejected the range probe (HTTP 416)"))
	}
	defer drain(resp)
	return nil, statusError(resp)
}

// Probe discovers the remote file's size and range support, retrying
// transient failures on fresh circuits.
func Probe(ctx context.Context, opt Options, url string) (*Target, error) {
	var last error
	for attempt := 1; attempt <= opt.Retries; attempt++ {
		cl, err := opt.Client.NewClient()
		if err != nil {
			return nil, err
		}
		t, err := probeOnce(ctx, cl, url)
		if err == nil {
			if t.Live != nil {
				t.liveClient = cl
			} else {
				cl.Close()
			}
			return t, nil
		}
		cl.Close()
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		if IsPermanent(err) {
			return nil, err
		}
		last = err
		opt.logf("probe attempt %d/%d failed: %v", attempt, opt.Retries, err)
		if attempt < opt.Retries {
			if err := sleepCtx(ctx, backoff(attempt)); err != nil {
				return nil, err
			}
		}
	}
	return nil, fmt.Errorf("could not reach the server after %d attempt(s): %w", opt.Retries, last)
}
