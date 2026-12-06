package fetch

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gonion/internal/testsocks"
	"gonion/internal/torclient"
)

const onionURL = "http://exampleexampleexample.onion/files/data.bin"

type rig struct {
	srv   *httptest.Server
	proxy *testsocks.Server
	data  []byte
}

func newRig(t *testing.T, size int, h func(data []byte) http.Handler) *rig {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h(data))
	proxy, err := testsocks.Start(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close(); srv.Close() })
	return &rig{srv: srv, proxy: proxy, data: data}
}

func serveContent(etag string) func([]byte) http.Handler {
	return func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if etag != "" {
				w.Header().Set("ETag", etag)
			}
			http.ServeContent(w, r, "data.bin", time.Time{}, bytes.NewReader(data))
		})
	}
}

func (r *rig) settings(t *testing.T) *Settings {
	return &Settings{
		Options: Options{
			Client:  &torclient.Config{SocksAddr: r.proxy.Addr(), Timeout: 5 * time.Second},
			Workers: 4,
			Retries: 2,
			Stall:   2 * time.Second,
			Logf:    t.Logf,
		},
		URL:       onionURL,
		Output:    filepath.Join(t.TempDir(), "data.bin"),
		ChunkSize: 64 << 10,
		MaxSize:   1 << 30,
	}
}

func assertFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("file content differs (%d vs %d bytes)", len(got), len(want))
	}
	for _, suffix := range []string{PartSuffix, ResumeSuffix} {
		if _, err := os.Stat(path + suffix); err == nil {
			t.Fatalf("%s left behind", suffix)
		}
	}
}

func TestRangedDownload(t *testing.T) {
	r := newRig(t, 1<<20+777, serveContent(`"v1"`))
	s := r.settings(t)
	sum := sha256.Sum256(r.data)
	s.SHA256 = hex.EncodeToString(sum[:])
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, r.data)
	if n := r.proxy.Identities(); n < 3 {
		t.Fatalf("only %d circuit identities used", n)
	}
	for _, h := range r.proxy.Hosts() {
		if h != "exampleexampleexample.onion" {
			t.Fatalf("unexpected host sent to proxy: %q", h)
		}
	}
}

func TestSHA256Mismatch(t *testing.T) {
	r := newRig(t, 100_000, serveContent(""))
	s := r.settings(t)
	s.SHA256 = strings.Repeat("0", 64)
	err := Download(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(s.Output); err == nil {
		t.Fatal("unverified file was published under the final name")
	}
}

func TestRefusesExistingOutput(t *testing.T) {
	r := newRig(t, 1000, serveContent(""))
	s := r.settings(t)
	os.WriteFile(s.Output, []byte("precious"), 0o600)
	if err := Download(context.Background(), s); err == nil {
		t.Fatal("overwrote existing file without --force")
	}
	if b, _ := os.ReadFile(s.Output); string(b) != "precious" {
		t.Fatal("existing file modified")
	}
	s.Force = true
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, r.data)
}

func TestResumeSkipsFinishedUnits(t *testing.T) {
	var healthy atomic.Bool
	var mu sync.Mutex
	var ranges []string
	r := newRig(t, 512<<10, func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			rg := req.Header.Get("Range")
			mu.Lock()
			ranges = append(ranges, rg)
			mu.Unlock()
			var start int
			fmt.Sscanf(rg, "bytes=%d-", &start)
			if !healthy.Load() && start >= 256<<10 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("ETag", `"stable"`)
			http.ServeContent(w, req, "", time.Time{}, bytes.NewReader(data))
		})
	})
	s := r.settings(t)
	s.Retries = 1
	if err := Download(context.Background(), s); err == nil {
		t.Fatal("first run should fail")
	}
	if _, err := os.Stat(s.Output + ResumeSuffix); err != nil {
		t.Fatal("no resume file after failure")
	}

	healthy.Store(true)
	mu.Lock()
	ranges = nil
	mu.Unlock()
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, r.data)
	for _, rg := range ranges {
		var start int
		fmt.Sscanf(rg, "bytes=%d-", &start)
		if start > 0 && start < 256<<10 {
			t.Fatalf("already-finished range %s fetched again", rg)
		}
	}
}

func TestResumeRejectsChangedFile(t *testing.T) {
	etag := atomic.Value{}
	etag.Store(`"one"`)
	fail := atomic.Bool{}
	fail.Store(true)
	r := newRig(t, 256<<10, func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var start int
			fmt.Sscanf(req.Header.Get("Range"), "bytes=%d-", &start)
			if fail.Load() && start >= 128<<10 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("ETag", etag.Load().(string))
			http.ServeContent(w, req, "", time.Time{}, bytes.NewReader(data))
		})
	})
	s := r.settings(t)
	s.Retries = 1
	_ = Download(context.Background(), s)
	etag.Store(`"two"`)
	fail.Store(false)
	var lines []string
	s.Infof = func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "changed remote file") {
		t.Fatalf("changed ETag not detected: %v", lines)
	}
}

// hijack answers a ranged request with a raw, hand-written response.
func hijack(w http.ResponseWriter, raw string) {
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	buf.WriteString(raw)
	buf.Flush()
}

func hostile(kind string) func([]byte) http.Handler {
	return func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			rg := req.Header.Get("Range")
			if rg == "bytes=0-" { // the probe
				http.ServeContent(w, req, "", time.Time{}, bytes.NewReader(data))
				return
			}
			var s, e int
			fmt.Sscanf(rg, "bytes=%d-%d", &s, &e)
			body := string(data[s : e+1])
			switch kind {
			case "overlong":
				hijack(w, fmt.Sprintf("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes %d-%d/%d\r\nConnection: close\r\n\r\n%sEXTRA", s, e, len(data), body))
			case "wrong-range":
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", 0, e-s, len(data)))
				w.WriteHeader(http.StatusPartialContent)
				io.WriteString(w, string(data[:e-s+1]))
			case "ignores-range":
				w.WriteHeader(http.StatusOK)
				w.Write(data)
			case "size-changes":
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", s, e, len(data)+1))
				w.WriteHeader(http.StatusPartialContent)
				io.WriteString(w, body)
			case "redirect":
				http.Redirect(w, req, "http://evil.example/steal", http.StatusFound)
			case "stall":
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", s, e, len(data)))
				w.Header().Set("Content-Length", fmt.Sprint(e-s+1))
				w.WriteHeader(http.StatusPartialContent)
				w.(http.Flusher).Flush()
				<-req.Context().Done()
			}
		})
	}
}

func TestHostileServers(t *testing.T) {
	for _, kind := range []string{"overlong", "wrong-range", "ignores-range", "size-changes", "redirect", "stall"} {
		t.Run(kind, func(t *testing.T) {
			r := newRig(t, 200_000, hostile(kind))
			s := r.settings(t)
			s.Stall = 300 * time.Millisecond
			done := make(chan error, 1)
			go func() { done <- Download(context.Background(), s) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("hostile server accepted")
				}
				t.Logf("rejected: %v", err)
			case <-time.After(60 * time.Second):
				t.Fatal("download hung")
			}
			if _, err := os.Stat(s.Output); err == nil {
				t.Fatal("bad data published under the final name")
			}
		})
	}
}

func TestNoRangeStreams(t *testing.T) {
	r := newRig(t, 300_000, func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Write(data) // no Content-Length set explicitly, ranges ignored
		})
	})
	s := r.settings(t)
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, r.data)
}

func TestMaxSizeEnforced(t *testing.T) {
	r := newRig(t, 300_000, serveContent(""))
	s := r.settings(t)
	s.MaxSize = 1000
	if err := Download(context.Background(), s); err == nil || !strings.Contains(err.Error(), "max-size") {
		t.Fatalf("got %v", err)
	}
	// Same cap when the server hides the size and just streams.
	r2 := newRig(t, 300_000, func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			conn, buf, _ := w.(http.Hijacker).Hijack()
			defer conn.Close()
			bw := bufio.NewWriter(buf)
			bw.WriteString("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
			bw.Write(data)
			bw.Flush()
		})
	})
	s2 := r2.settings(t)
	s2.MaxSize = 1000
	if err := Download(context.Background(), s2); err == nil || !strings.Contains(err.Error(), "max-size") {
		t.Fatalf("unsized stream: got %v", err)
	}
	if _, err := os.Stat(s2.Output + PartSuffix); err == nil {
		t.Fatal("oversized partial data left on disk")
	}
}

func TestEmptyFile(t *testing.T) {
	r := newRig(t, 0, serveContent(""))
	s := r.settings(t)
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, nil)
}

func TestCancelKeepsResumeState(t *testing.T) {
	r := newRig(t, 400_000, hostile("stall"))
	s := r.settings(t)
	s.Stall = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(500 * time.Millisecond); cancel() }()
	start := time.Now()
	if err := Download(ctx, s); err == nil {
		t.Fatal("expected cancellation")
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("cancellation was not prompt")
	}
	if _, err := os.Stat(s.Output + ResumeSuffix); err != nil {
		t.Fatal("resume file missing after cancel")
	}
}

func TestNoResumeLeavesNothing(t *testing.T) {
	r := newRig(t, 200_000, hostile("wrong-range"))
	s := r.settings(t)
	s.NoResume = true
	if err := Download(context.Background(), s); err == nil {
		t.Fatal("expected failure")
	}
	entries, _ := os.ReadDir(filepath.Dir(s.Output))
	if len(entries) != 0 {
		t.Fatalf("--no-resume left files: %v", entries)
	}
}

// A server that gzips the file for clients accepting gzip must still give
// the exact original bytes: gonion re-asks for the file uncompressed.
func TestCompressingServerFallsBackToIdentity(t *testing.T) {
	var gzipped atomic.Int32
	r := newRig(t, 300<<10, func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if strings.Contains(req.Header.Get("Accept-Encoding"), "gzip") {
				gzipped.Add(1)
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				zw.Write(data)
				zw.Close()
				return
			}
			http.ServeContent(w, req, "data.bin", time.Time{}, bytes.NewReader(data))
		})
	})
	s := r.settings(t)
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, r.data)
	if gzipped.Load() != 1 {
		t.Fatalf("expected exactly one compressed answer (the first probe), got %d", gzipped.Load())
	}
}

// Some servers answer the open-ended probe plainly but compress a bounded
// byte range. The worker must re-ask for that range uncompressed rather
// than fail the whole download.
func TestCompressedRangeFallsBackToIdentity(t *testing.T) {
	var gzipped atomic.Int32
	r := newRig(t, 300<<10, func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			rg := req.Header.Get("Range")
			if strings.HasPrefix(rg, "bytes=") && !strings.HasSuffix(rg, "-") &&
				strings.Contains(req.Header.Get("Accept-Encoding"), "gzip") {
				gzipped.Add(1)
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Range", "bytes 0-0/1")
				w.WriteHeader(http.StatusPartialContent)
				zw := gzip.NewWriter(w)
				zw.Write(data)
				zw.Close()
				return
			}
			http.ServeContent(w, req, "data.bin", time.Time{}, bytes.NewReader(data))
		})
	})
	s := r.settings(t)
	s.Retries = 1 // the switch to identity must not need a spare retry
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, r.data)
	if gzipped.Load() == 0 {
		t.Fatal("the server never compressed a range; the test proves nothing")
	}
}

// A server without ranges whose first answer breaks off and whose retry
// comes back compressed must still give the original bytes.
func TestCompressedStreamRetryFallsBackToIdentity(t *testing.T) {
	var calls, gzipped atomic.Int32
	r := newRig(t, 300<<10, func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusOK)
				w.Write(data[:len(data)/2])
				panic(http.ErrAbortHandler)
			}
			if strings.Contains(req.Header.Get("Accept-Encoding"), "gzip") {
				gzipped.Add(1)
				w.Header().Del("Content-Length")
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				zw.Write(data)
				zw.Close()
				return
			}
			w.Write(data)
		})
	})
	s := r.settings(t)
	s.Retries = 2
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, r.data)
	if gzipped.Load() == 0 {
		t.Fatal("the server never compressed a retry; the test proves nothing")
	}
}

// Units must vary in size, and stealth pauses must actually happen.
func TestVariedUnitsAndPauses(t *testing.T) {
	var mu sync.Mutex
	lens := map[int64]bool{}
	r := newRig(t, 512<<10, func(data []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var s, e int64
			if n, _ := fmt.Sscanf(req.Header.Get("Range"), "bytes=%d-%d", &s, &e); n == 2 {
				mu.Lock()
				lens[e-s+1] = true
				mu.Unlock()
			}
			http.ServeContent(w, req, "data.bin", time.Time{}, bytes.NewReader(data))
		})
	})
	s := r.settings(t)
	s.Workers, s.Stealth = 2, true
	s.PauseMin, s.PauseMax = 100*time.Millisecond, 100*time.Millisecond
	start := time.Now()
	if err := Download(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	assertFile(t, s.Output, r.data)
	if len(lens) < 3 {
		t.Fatalf("unit sizes do not vary: %v", lens)
	}
	// At least len(units)-2 pauses spread over two workers.
	if min := time.Duration(len(lens)-2) * 100 * time.Millisecond / 2; time.Since(start) < min {
		t.Fatalf("finished in %s, pauses missing (want >= %s)", time.Since(start), min)
	}
}
