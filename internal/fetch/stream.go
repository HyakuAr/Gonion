package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"gonion/internal/progress"
	"gonion/internal/torclient"
)

// Stream downloads over one connection when the server has no range
// support or no known size. It cannot resume within a transfer, so each
// retry restarts from byte zero. maxSize is enforced while reading, so a
// server that lies about (or omits) its length cannot fill the disk.
func Stream(ctx context.Context, opt Options, t *Target, f *os.File, maxSize int64, meter *progress.Meter) (int64, error) {
	var last error
	for attempt := 1; attempt <= opt.Retries; attempt++ {
		n, err := streamAttempt(ctx, opt, t, f, maxSize, meter)
		if err == nil {
			return n, nil
		}
		if ctx.Err() != nil {
			return 0, context.Cause(ctx)
		}
		if errors.Is(err, errCompressed) && !opt.Client.IdentityEncoding {
			c := *opt.Client // opt is this call's own copy
			c.IdentityEncoding = true
			opt.Client = &c
			last = err
			opt.logf("server compressed the file; asking for it uncompressed")
			attempt-- // the switch happens once and does not use up a retry
			continue
		}
		if IsPermanent(err) {
			return 0, err
		}
		last = err
		opt.logf("stream attempt %d/%d: %v", attempt, opt.Retries, err)
		if attempt < opt.Retries {
			if err := sleepCtx(ctx, backoff(attempt)); err != nil {
				return 0, err
			}
		}
	}
	return 0, fmt.Errorf("download failed after %d attempt(s): %w", opt.Retries, last)
}

// streamAttempt uses the probe's live response first, then fresh circuits.
func streamAttempt(ctx context.Context, opt Options, t *Target, f *os.File, maxSize int64, meter *progress.Meter) (int64, error) {
	resp := t.Live
	t.Live = nil
	if resp == nil {
		cl, err := opt.Client.NewClient()
		if err != nil {
			return 0, permanent(err)
		}
		defer cl.Close()
		if resp, err = fetchWhole(ctx, cl, t.URL); err != nil {
			return 0, err
		}
	}
	defer resp.Body.Close()
	return streamOnce(resp, f, maxSize, opt.Stall, meter)
}

func fetchWhole(ctx context.Context, cl *torclient.Client, url string) (*http.Response, error) {
	req, err := cl.NewRequest(ctx, url)
	if err != nil {
		return nil, permanent(err)
	}
	resp, err := cl.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer drain(resp)
		return nil, statusError(resp)
	}
	return resp, nil
}

func streamOnce(resp *http.Response, f *os.File, maxSize int64, stall time.Duration, meter *progress.Meter) (int64, error) {
	if compressed(resp) {
		return 0, permanent(errCompressed)
	}
	if resp.ContentLength > maxSize {
		return 0, permanent(fmt.Errorf("remote file is %d bytes, above the --max-size limit", resp.ContentLength))
	}
	if err := f.Truncate(0); err != nil {
		return 0, permanent(err)
	}
	meter.Set(0)

	var stalled atomic.Bool
	timer := time.AfterFunc(stall, func() { stalled.Store(true); _ = resp.Body.Close() })
	defer timer.Stop()

	buf := make([]byte, bufSize)
	var n int64
	for {
		m, err := resp.Body.Read(buf)
		if m > 0 {
			timer.Reset(stall)
			if n+int64(m) > maxSize {
				return n, permanent(errors.New("download exceeded the --max-size limit; aborted"))
			}
			if _, werr := f.WriteAt(buf[:m], n); werr != nil {
				return n, permanent(fmt.Errorf("writing to disk: %w", werr))
			}
			n += int64(m)
			meter.Add(int64(m))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if stalled.Load() {
				return n, fmt.Errorf("stalled: no data for %s", stall)
			}
			return n, err
		}
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return n, fmt.Errorf("got %d bytes, server announced %d", n, resp.ContentLength)
	}
	return n, nil
}
