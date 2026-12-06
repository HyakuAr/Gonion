package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"gonion/internal/httprange"
	"gonion/internal/plan"
	"gonion/internal/progress"
	"gonion/internal/resume"
	"gonion/internal/torclient"
)

const bufSize = 256 << 10

var errOverlong = errors.New("server sent more bytes than requested")

// errCompressedRange wraps errCompressed, so a worker can tell it apart
// and retry the unit uncompressed.
var errCompressedRange = fmt.Errorf("%w: a compressed byte range is not a piece of the file itself", errCompressed)

// Job is one ranged download handed to the worker pool.
type Job struct {
	URL    string
	Size   int64
	ETag   string
	File   *os.File
	Chunks []plan.Chunk
	// Pending holds indexes into Chunks still to fetch.
	Pending []int
	Meter   *progress.Meter
	// OnDone runs after a unit is written and hashed. Calls are serialized.
	OnDone func(idx int, sha256 string) error
}

// Run fetches every pending unit with a pool of workers. Each worker
// keeps one circuit and only switches to a new identity after a failure,
// so fast circuits naturally take more units than slow ones. Units are
// handed out in the order of job.Pending; workers start after a random
// delay of up to opt.StartJitter and pause between units when asked to.
func Run(ctx context.Context, opt Options, job *Job) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	queue := make(chan int)
	var (
		mu     sync.Mutex
		failed int
		wg     sync.WaitGroup
	)
	workers := max(min(opt.Workers, len(job.Pending)), 1)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := &worker{opt: &opt, job: job, buf: make([]byte, bufSize)}
			defer w.closeClient()
			if sleepCtx(ctx, randDuration(0, opt.StartJitter)) != nil {
				return
			}
			first := true
			for idx := range queue {
				if !first && opt.PauseMax > 0 {
					if sleepCtx(ctx, randDuration(opt.PauseMin, opt.PauseMax)) != nil {
						return
					}
				}
				first = false
				c := job.Chunks[idx]
				err := w.unit(ctx, c)
				if err == nil {
					var sum string
					if sum, err = resume.HashRange(job.File, c.Start, c.End); err == nil {
						mu.Lock()
						err = job.OnDone(idx, sum)
						mu.Unlock()
					}
					if err != nil {
						cancel(permanent(fmt.Errorf("saving progress: %w", err)))
						return
					}
					continue
				}
				if ctx.Err() != nil {
					return
				}
				if IsPermanent(err) {
					cancel(fmt.Errorf("bytes %d-%d: %w", c.Start, c.End, err))
					return
				}
				opt.logf("bytes %d-%d gave up: %v", c.Start, c.End, err)
				mu.Lock()
				failed++
				mu.Unlock()
			}
		}()
	}

feed:
	for _, idx := range job.Pending {
		select {
		case queue <- idx:
		case <-ctx.Done():
			break feed
		}
	}
	close(queue)
	wg.Wait()

	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if failed > 0 {
		return fmt.Errorf("%d unit(s) still failing after %d attempts each; progress is saved, run the same command again to continue", failed, opt.Retries)
	}
	return nil
}

type worker struct {
	opt *Options
	job *Job
	cl  *torclient.Client
	buf []byte
	// identity is set once the server compressed a unit: this worker's
	// next circuits ask for the file uncompressed. The probe may have been
	// answered plainly while a byte range comes back compressed.
	identity bool
}

func (w *worker) closeClient() {
	if w.cl != nil {
		w.cl.Close()
		w.cl = nil
	}
}

// unit downloads one chunk, resuming inside it after a broken transfer.
func (w *worker) unit(ctx context.Context, c plan.Chunk) error {
	var written int64
	var last error
	for attempt := 1; attempt <= w.opt.Retries; attempt++ {
		if w.cl == nil {
			cfg := w.opt.Client
			if w.identity && !cfg.IdentityEncoding {
				c := *cfg
				c.IdentityEncoding = true
				cfg = &c
			}
			cl, err := cfg.NewClient()
			if err != nil {
				return permanent(err)
			}
			w.cl = cl
		}
		n, err := w.attempt(ctx, c, written)
		if errors.Is(err, errOverlong) {
			// Distrust everything this response delivered for the unit.
			w.job.Meter.Add(-(written + n))
			written = 0
		} else {
			written += n
		}
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if errors.Is(err, errCompressed) && !w.identity && !w.opt.Client.IdentityEncoding {
			w.identity = true
			last = err
			w.closeClient()
			w.opt.logf("bytes %d-%d: server compressed the range; asking for it uncompressed", c.Start, c.End)
			attempt-- // the switch happens once and does not use up a retry
			continue
		}
		if IsPermanent(err) {
			return err
		}
		last = err
		w.closeClient() // a new identity means a new circuit
		w.opt.logf("bytes %d-%d attempt %d/%d: %v", c.Start, c.End, attempt, w.opt.Retries, err)
		if attempt < w.opt.Retries {
			if err := sleepCtx(ctx, backoff(attempt)); err != nil {
				return err
			}
		}
	}
	return last
}

func (w *worker) attempt(ctx context.Context, c plan.Chunk, done int64) (int64, error) {
	start := c.Start + done
	req, err := w.cl.NewRequest(ctx, w.job.URL)
	if err != nil {
		return 0, permanent(err)
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, c.End))
	if w.job.ETag != "" {
		// If the file changed, the server answers 200 instead of 206 and we
		// stop rather than splice two different versions together.
		req.Header.Set("If-Range", w.job.ETag)
	}
	resp, err := w.cl.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if err := w.job.check(resp, start, c.End); err != nil {
		return 0, err
	}
	return copyAt(resp.Body, w.job.File, start, c.End-start+1, w.opt.Stall, w.buf, w.job.Meter)
}

// check verifies the response is exactly the byte range we asked for, of
// the same remote file we probed.
func (j *Job) check(resp *http.Response, start, end int64) error {
	want := end - start + 1
	if compressed(resp) {
		return permanent(errCompressedRange)
	}
	if j.ETag != "" {
		if et := resp.Header.Get("ETag"); et != "" && et != j.ETag {
			return permanent(errors.New("remote file changed (ETag differs); delete the .gonion-part file to start over"))
		}
	}
	switch resp.StatusCode {
	case http.StatusPartialContent:
		cr, err := httprange.Parse(resp.Header.Get("Content-Range"))
		if err != nil {
			return err
		}
		if cr.First != start || cr.Last != end {
			return permanent(fmt.Errorf("server returned bytes %d-%d when asked for %d-%d", cr.First, cr.Last, start, end))
		}
		if cr.Total != j.Size {
			return permanent(errors.New("remote file size changed during download"))
		}
		if resp.ContentLength >= 0 && resp.ContentLength != want {
			return fmt.Errorf("Content-Length %d does not match the %d bytes requested", resp.ContentLength, want)
		}
		return nil
	case http.StatusOK:
		if start != 0 || end != j.Size-1 {
			return permanent(errors.New("server ignored the Range request (file changed or ranges unsupported)"))
		}
		if resp.ContentLength >= 0 && resp.ContentLength != j.Size {
			return fmt.Errorf("Content-Length %d does not match file size %d", resp.ContentLength, j.Size)
		}
		return nil
	case http.StatusRequestedRangeNotSatisfiable:
		return permanent(errors.New("server says the range is not satisfiable (file shrank?)"))
	}
	return statusError(resp)
}

// copyAt copies exactly expected bytes from body to f at off. It never
// writes past expected, aborts when no data arrives for stall, and
// reports errOverlong if the body is longer than expected.
func copyAt(body io.ReadCloser, f io.WriterAt, off, expected int64, stall time.Duration, buf []byte, meter *progress.Meter) (int64, error) {
	var stalled atomic.Bool
	timer := time.AfterFunc(stall, func() { stalled.Store(true); _ = body.Close() })
	defer timer.Stop()

	var n int64
	for n < expected {
		want := min(int64(len(buf)), expected-n)
		m, err := body.Read(buf[:want])
		if m > 0 {
			timer.Reset(stall)
			if _, werr := f.WriteAt(buf[:m], off+n); werr != nil {
				return n, permanent(fmt.Errorf("writing to disk: %w", werr))
			}
			n += int64(m)
			meter.Add(int64(m))
		}
		if err != nil {
			if n == expected && errors.Is(err, io.EOF) {
				return n, nil
			}
			if stalled.Load() {
				return n, fmt.Errorf("stalled: no data for %s", stall)
			}
			if errors.Is(err, io.EOF) {
				return n, fmt.Errorf("connection closed early: got %d of %d bytes", n, expected)
			}
			return n, err
		}
	}
	// The body must end exactly here. Data beyond this point means the
	// server is broken or hostile.
	var extra [1]byte
	if m, _ := body.Read(extra[:]); m > 0 {
		return n, errOverlong
	}
	return n, nil
}
