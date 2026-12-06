// Package progress draws a single-line progress meter on a terminal.
package progress

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Meter struct {
	out   io.Writer
	total int64 // -1 if unknown
	done  atomic.Int64
	base  int64 // bytes already present when the meter started (resume)
	start time.Time

	stop     chan struct{}
	wg       sync.WaitGroup
	lastLen  int
	disabled bool
}

// New returns a meter. A nil writer gives a meter that only counts.
func New(out io.Writer, total, already int64) *Meter {
	m := &Meter{out: out, total: total, base: already, start: time.Now(), stop: make(chan struct{}), disabled: out == nil}
	m.done.Store(already)
	return m
}

func (m *Meter) Add(n int64) { m.done.Add(n) }
func (m *Meter) Set(n int64) { m.done.Store(n) }
func (m *Meter) Done() int64 { return m.done.Load() }

func (m *Meter) Start() {
	if m.disabled {
		return
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-t.C:
				m.draw()
			}
		}
	}()
}

// Stop draws a final line and ends it with a newline.
func (m *Meter) Stop() {
	if m.disabled {
		return
	}
	close(m.stop)
	m.wg.Wait()
	m.draw()
	fmt.Fprintln(m.out)
}

func (m *Meter) draw() {
	done := m.done.Load()
	elapsed := time.Since(m.start).Seconds()
	var rate float64
	if elapsed > 0 {
		rate = float64(done-m.base) / elapsed
	}
	var line string
	if m.total > 0 {
		frac := min(float64(done)/float64(m.total), 1)
		filled := int(frac * 28)
		eta := "--"
		if rate > 0 && done < m.total {
			eta = (time.Duration(float64(m.total-done)/rate) * time.Second).Round(time.Second).String()
		}
		line = fmt.Sprintf("[%s%s] %5.1f%%  %s / %s  %s/s  ETA %s",
			strings.Repeat("#", filled), strings.Repeat(".", 28-filled), frac*100,
			Bytes(done), Bytes(m.total), Bytes(int64(rate)), eta)
	} else {
		line = fmt.Sprintf("%s  %s/s", Bytes(done), Bytes(int64(rate)))
	}
	pad := ""
	if n := m.lastLen - len(line); n > 0 {
		pad = strings.Repeat(" ", n)
	}
	m.lastLen = len(line)
	fmt.Fprintf(m.out, "\r%s%s", line, pad)
}

// Bytes formats n in binary units.
func Bytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 5; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
