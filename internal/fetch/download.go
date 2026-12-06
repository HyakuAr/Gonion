package fetch

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"time"

	"gonion/internal/fsutil"
	"gonion/internal/plan"
	"gonion/internal/progress"
	"gonion/internal/resume"
)

const (
	PartSuffix   = ".gonion-part"
	ResumeSuffix = ".gonion-resume"
	saveInterval = 2 * time.Second
)

// Settings describe one download.
type Settings struct {
	Options
	URL       string
	Output    string // final path; data lands in Output+PartSuffix until verified
	Force     bool   // allow replacing an existing Output
	NoResume  bool   // never write a resume file; delete partial data on failure
	ChunkSize int64  // about this many bytes per unit; 0 = automatic
	Stealth   bool   // few, large units (see plan.StealthSize)
	MaxSize   int64  // hard cap on the download size, in bytes
	SHA256    string // expected whole-file hash (lowercase hex), optional
	Progress  io.Writer
	Infof     func(format string, args ...any)
}

func (s *Settings) info(format string, args ...any) {
	if s.Infof != nil {
		s.Infof(format, args...)
	}
}

// Download fetches s.URL into s.Output. The output name only appears once
// the whole file is present (and matches SHA256 when given), so a partial
// file never looks like a finished one.
func Download(ctx context.Context, s *Settings) error {
	exists, err := fsutil.RegularOrMissing(s.Output)
	if err != nil {
		return permanent(err)
	}
	if exists && !s.Force {
		return permanent(fmt.Errorf("%s already exists (use --force to replace it)", s.Output))
	}
	part, manPath := s.Output+PartSuffix, s.Output+ResumeSuffix
	if _, err := fsutil.RegularOrMissing(part); err != nil {
		return permanent(err)
	}

	t, err := Probe(ctx, s.Options, s.URL)
	if err != nil {
		return err
	}
	defer t.Close()
	s.logf("server answered over %s", t.Proto)
	if t.Identity && !s.Client.IdentityEncoding {
		c := *s.Client
		c.IdentityEncoding = true
		s.Client = &c
	}

	if t.Size > s.MaxSize {
		return permanent(fmt.Errorf("remote file is %s, above the --max-size limit of %s",
			progress.Bytes(t.Size), progress.Bytes(s.MaxSize)))
	}
	if ct := t.ContentType; len(ct) >= 9 && ct[:9] == "text/html" {
		s.info("warning: server says this is an HTML page (Content-Type %q), not a file", truncate(ct, 80))
	}
	if t.Size >= 0 {
		s.info("size: %s (%d bytes), byte ranges: %v", progress.Bytes(t.Size), t.Size, t.Ranges)
	} else {
		s.info("size: unknown, streaming until the server closes the connection")
	}

	if t.Ranges && t.Size > 0 {
		return s.ranged(ctx, t, part, manPath)
	}
	return s.single(ctx, t, part, manPath)
}

// single handles empty files, unknown sizes and servers without ranges.
func (s *Settings) single(ctx context.Context, t *Target, part, manPath string) error {
	_ = removeIfExists(manPath)
	if t.Size == 0 && t.Live == nil { // known-empty file
		f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return permanent(err)
		}
		if err := closeSynced(f); err != nil {
			return err
		}
		return s.finalize(part, manPath, 0)
	}
	if s.Workers > 1 {
		s.info("server does not support byte ranges: using a single circuit, and resume is not possible")
	}
	f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return permanent(err)
	}
	meter := progress.New(s.Progress, t.Size, 0)
	meter.Start()
	n, err := Stream(ctx, s.Options, t, f, s.MaxSize, meter)
	meter.Stop()
	if err != nil {
		_ = f.Close()
		_ = os.Remove(part)
		return err
	}
	if err := closeSynced(f); err != nil {
		return err
	}
	return s.finalize(part, manPath, n)
}

func (s *Settings) ranged(ctx context.Context, t *Target, part, manPath string) error {
	source := resume.Fingerprint("url", s.URL)
	validator := resume.Fingerprint("etag", t.ETag)

	var m *resume.Manifest
	if !s.NoResume {
		loaded, err := resume.Load(manPath)
		switch {
		case err != nil:
			s.info("ignoring unusable resume file: %v", err)
		case loaded != nil && !loaded.Matches(source, validator, t.Size):
			s.info("resume file belongs to a different or changed remote file; starting over")
		case loaded != nil:
			if fi, err := os.Lstat(part); err == nil && fi.Mode().IsRegular() && fi.Size() == t.Size {
				m = loaded
			} else {
				s.info("partial file missing or wrong size; starting over")
			}
		}
	} else {
		_ = removeIfExists(manPath)
	}

	var f *os.File
	var err error
	if m != nil {
		if f, err = os.OpenFile(part, os.O_RDWR, 0); err != nil {
			return permanent(err)
		}
		bad := 0
		for i := range m.Chunks {
			c := &m.Chunks[i]
			if !c.Done {
				continue
			}
			if sum, err := resume.HashRange(f, c.Start, c.End); err != nil || sum != c.SHA256 {
				c.Done, c.SHA256 = false, ""
				bad++
			}
		}
		s.info("resuming: %s already verified on disk", progress.Bytes(m.DoneBytes()))
		if bad > 0 {
			s.info("%d previously finished unit(s) failed re-verification and will be downloaded again", bad)
		}
	} else {
		size := s.ChunkSize
		switch {
		case size > 0:
		case s.Stealth:
			size = plan.StealthSize(t.Size, s.Workers)
		default:
			size = plan.AutoSize(t.Size, s.Workers)
		}
		// Unit sizes vary at random so the ranges are not a recognisable
		// grid. The plan is stored in the resume file, so a resumed
		// download keeps the same units.
		chunks, err := plan.Varied(t.Size, size, rand.Int64N)
		if err != nil {
			return permanent(err)
		}
		m = resume.New(source, validator, t.Size, chunks)
		if f, err = os.OpenFile(part, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600); err != nil {
			return permanent(err)
		}
		if err := f.Truncate(t.Size); err != nil {
			_ = f.Close()
			return permanent(err)
		}
	}

	save := func() error {
		if s.NoResume {
			return nil
		}
		return m.Save(manPath)
	}
	if err := save(); err != nil {
		_ = f.Close()
		return permanent(fmt.Errorf("writing resume file: %w", err))
	}

	var pending []int
	for i, c := range m.Chunks {
		if !c.Done {
			pending = append(pending, i)
		}
	}
	// Fetch units in random order rather than front to back.
	rand.Shuffle(len(pending), func(i, j int) { pending[i], pending[j] = pending[j], pending[i] })
	s.info("downloading %d unit(s) over up to %d circuit(s)", len(pending), min(s.Workers, max(len(pending), 1)))

	meter := progress.New(s.Progress, t.Size, m.DoneBytes())
	lastSave := time.Now()
	job := &Job{
		URL: t.URL, Size: t.Size, ETag: t.ETag, File: f,
		Chunks: m.Plan(), Pending: pending, Meter: meter,
		OnDone: func(i int, sum string) error {
			m.Chunks[i].Done, m.Chunks[i].SHA256 = true, sum
			if time.Since(lastSave) < saveInterval {
				return nil
			}
			lastSave = time.Now()
			return save()
		},
	}
	meter.Start()
	runErr := Run(ctx, s.Options, job)
	meter.Stop()

	if runErr != nil {
		_ = f.Sync()
		_ = f.Close()
		if s.NoResume {
			_ = os.Remove(part)
			return runErr
		}
		if err := save(); err != nil {
			return errors.Join(runErr, fmt.Errorf("writing resume file: %w", err))
		}
		return runErr
	}
	if err := closeSynced(f); err != nil {
		return err
	}
	return s.finalize(part, manPath, t.Size)
}

// finalize checks the size and optional hash, then moves the part file
// into place and removes the resume file.
func (s *Settings) finalize(part, manPath string, size int64) error {
	fi, err := os.Stat(part)
	if err != nil {
		return permanent(err)
	}
	if fi.Size() != size {
		return fmt.Errorf("size check failed: expected %d bytes, have %d", size, fi.Size())
	}
	if s.SHA256 != "" {
		sum, err := resume.HashFile(part)
		if err != nil {
			return permanent(err)
		}
		if subtle.ConstantTimeCompare([]byte(sum), []byte(s.SHA256)) != 1 {
			_ = removeIfExists(manPath)
			return permanent(fmt.Errorf("SHA-256 mismatch: expected %s, got %s (data kept in %s)", s.SHA256, sum, part))
		}
		s.info("SHA-256 verified")
	}
	exists, err := fsutil.RegularOrMissing(s.Output)
	if err != nil {
		return permanent(err)
	}
	if exists && !s.Force {
		return permanent(fmt.Errorf("%s appeared during the download; data kept in %s", s.Output, part))
	}
	if err := os.Rename(part, s.Output); err != nil {
		return permanent(err)
	}
	_ = removeIfExists(manPath)
	return nil
}

func closeSynced(f *os.File) error {
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return permanent(fmt.Errorf("flushing to disk: %w", err))
	}
	return f.Close()
}

func removeIfExists(p string) error {
	err := os.Remove(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
