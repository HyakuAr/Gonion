// Package resume persists download progress so an interrupted download can
// continue. The resume file holds no plaintext URL or ETag, only
// SHA-256 fingerprints. It is loaded with strict size, schema and
// consistency checks, because anything on disk may have been tampered with.
package resume

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"gonion/internal/fsutil"
	"gonion/internal/plan"
)

const (
	Version         = 1
	maxManifestSize = 16 << 20
)

type Chunk struct {
	Start  int64  `json:"start"`
	End    int64  `json:"end"`
	Done   bool   `json:"done"`
	SHA256 string `json:"sha256,omitempty"`
}

type Manifest struct {
	Version   int     `json:"version"`
	Source    string  `json:"source"`    // Fingerprint of the URL
	Validator string  `json:"validator"` // Fingerprint of the ETag ("" fingerprint if none)
	Size      int64   `json:"size"`
	Chunks    []Chunk `json:"chunks"`
}

// Fingerprint hashes a value under a domain label. Note: anyone holding
// the resume file can still test whether it matches a URL they guess; use
// --no-resume if even that is unacceptable.
func Fingerprint(label, value string) string {
	sum := sha256.Sum256([]byte("gonion/v1/" + label + "\x00" + value))
	return hex.EncodeToString(sum[:])
}

func New(source, validator string, size int64, chunks []plan.Chunk) *Manifest {
	m := &Manifest{Version: Version, Source: source, Validator: validator, Size: size}
	m.Chunks = make([]Chunk, len(chunks))
	for i, c := range chunks {
		m.Chunks[i] = Chunk{Start: c.Start, End: c.End}
	}
	return m
}

// Plan returns the chunk layout recorded in the manifest.
func (m *Manifest) Plan() []plan.Chunk {
	out := make([]plan.Chunk, len(m.Chunks))
	for i, c := range m.Chunks {
		out[i] = plan.Chunk{Start: c.Start, End: c.End}
	}
	return out
}

// Matches reports whether the manifest describes the same remote file.
func (m *Manifest) Matches(source, validator string, size int64) bool {
	return m.Source == source && m.Validator == validator && m.Size == size
}

// DoneBytes is the total length of completed chunks.
func (m *Manifest) DoneBytes() int64 {
	var n int64
	for _, c := range m.Chunks {
		if c.Done {
			n += c.End - c.Start + 1
		}
	}
	return n
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Validate checks the manifest is internally consistent: chunks tile
// [0, Size) exactly, in order, and hashes are well formed.
func (m *Manifest) Validate() error {
	if m.Version != Version {
		return fmt.Errorf("unsupported resume version %d", m.Version)
	}
	if !isHex64(m.Source) || !isHex64(m.Validator) {
		return errors.New("malformed fingerprint")
	}
	if m.Size < 0 || len(m.Chunks) > plan.MaxChunks {
		return errors.New("size or chunk count out of range")
	}
	var next int64
	for i, c := range m.Chunks {
		if c.Start != next || c.End < c.Start || c.End >= m.Size {
			return fmt.Errorf("chunk %d does not tile the file", i)
		}
		if c.Done != (c.SHA256 != "") || (c.SHA256 != "" && !isHex64(c.SHA256)) {
			return fmt.Errorf("chunk %d has an inconsistent hash", i)
		}
		next = c.End + 1
	}
	if next != m.Size {
		return errors.New("chunks do not cover the whole file")
	}
	return nil
}

// Load reads and validates a manifest. A missing file returns (nil, nil).
func Load(path string) (*Manifest, error) {
	exists, err := fsutil.RegularOrMissing(path)
	if err != nil || !exists {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxManifestSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxManifestSize {
		return nil, errors.New("resume file too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("resume file corrupt: %w", err)
	}
	if dec.More() {
		return nil, errors.New("resume file has trailing data")
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("resume file rejected: %w", err)
	}
	return &m, nil
}

// Save writes the manifest atomically with owner-only permissions.
func (m *Manifest) Save(path string) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, data)
}

// HashRange returns the hex SHA-256 of f[start..end] (inclusive).
func HashRange(f io.ReaderAt, start, end int64) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, start, end-start+1))
	if err != nil {
		return "", err
	}
	if n != end-start+1 {
		return "", io.ErrUnexpectedEOF
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashFile returns the hex SHA-256 of a whole file.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
