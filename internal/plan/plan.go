// Package plan splits a byte range into work units.
package plan

import (
	"errors"
	"fmt"
)

// MaxChunks caps how many units one download may have, which bounds the
// resume file and per-unit bookkeeping regardless of input.
const MaxChunks = 1 << 16

const (
	minAutoChunk = 1 << 20   // 1 MiB
	maxAutoChunk = 256 << 20 // 256 MiB
)

// Chunk is an inclusive byte range [Start, End].
type Chunk struct {
	Start, End int64
}

func (c Chunk) Len() int64 { return c.End - c.Start + 1 }

// AutoSize picks a unit size giving each worker about four units, so fast
// circuits can steal work from slow ones, clamped to [1 MiB, 256 MiB].
func AutoSize(total int64, workers int) int64 {
	if workers < 1 {
		workers = 1
	}
	s := total / (int64(workers) * 4)
	return min(max(s, minAutoChunk), maxAutoChunk)
}

// BySize splits [0, total) into units of size bytes (the last may be shorter).
func BySize(total, size int64) ([]Chunk, error) {
	if total < 0 {
		return nil, errors.New("plan: negative total size")
	}
	if size <= 0 {
		return nil, errors.New("plan: chunk size must be positive")
	}
	if total == 0 {
		return nil, nil
	}
	n := total / size
	if total%size != 0 {
		n++
	}
	if n > MaxChunks {
		return nil, fmt.Errorf("plan: %d chunks exceeds the limit of %d; use a larger chunk size", n, MaxChunks)
	}
	chunks := make([]Chunk, 0, n)
	for start := int64(0); start < total; start += size {
		end := min(start+size, total) - 1
		chunks = append(chunks, Chunk{Start: start, End: end})
	}
	return chunks, nil
}
