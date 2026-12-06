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

// Stealth unit sizes: few, large requests. Each circuit gets about two
// units, clamped to [8 MiB, 1 GiB].
const (
	minStealthChunk = 8 << 20
	maxStealthChunk = 1 << 30
)

// StealthSize picks the unit size for stealth mode, where fewer requests
// matter more than load balancing between circuits.
func StealthSize(total int64, workers int) int64 {
	if workers < 1 {
		workers = 1
	}
	s := total / (int64(workers) * 2)
	return min(max(s, minStealthChunk), maxStealthChunk)
}

// Varied splits [0, total) into units whose lengths are drawn at random
// between half and one and a half times size, so the ranges a server sees
// are neither uniform nor round numbers. rnd(n) must return a value in
// [0, n); pass a source the server cannot predict.
func Varied(total, size int64, rnd func(n int64) int64) ([]Chunk, error) {
	if total < 0 {
		return nil, errors.New("plan: negative total size")
	}
	if size <= 0 {
		return nil, errors.New("plan: chunk size must be positive")
	}
	if total == 0 {
		return nil, nil
	}
	lo := max(size/2, 1)
	hi := size + size/2
	if size > 1<<61 { // avoid overflow; such sizes never come from real files
		hi = size
	}
	var chunks []Chunk
	for start := int64(0); start < total; {
		left := total - start
		n := left
		if left > hi {
			n = lo + rnd(hi-lo+1)
		}
		chunks = append(chunks, Chunk{Start: start, End: start + n - 1})
		if len(chunks) > MaxChunks {
			return nil, fmt.Errorf("plan: more than %d chunks; use a larger chunk size", MaxChunks)
		}
		start += n
	}
	return chunks, nil
}
