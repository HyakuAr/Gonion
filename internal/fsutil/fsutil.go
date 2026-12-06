// Package fsutil holds the file-system safety helpers: filename
// sanitising, symlink-safe checks and atomic writes.
package fsutil

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxNameBytes = 200
	fallbackName = "download.bin"
)

// NameFromURL derives a safe local file name from a URL's last path segment.
func NameFromURL(u *url.URL) string {
	p := u.EscapedPath()
	base := path.Base(p)
	if base == "/" || base == "." || base == "" {
		return fallbackName
	}
	if dec, err := url.PathUnescape(base); err == nil {
		base = dec
	}
	return SanitizeFilename(base)
}

// SanitizeFilename turns an untrusted string into a single, inert path
// component that is safe on Windows and Unix:
//   - no separators, drive colons, wildcards or other reserved characters
//   - no control characters, invisible format characters or bidi overrides
//     (which can disguise "evil‮gpj.exe" as "evilexe.jpg")
//   - no leading dots or dashes (hidden files, option injection)
//   - no Windows device names (CON, NUL, COM1, ...)
//   - at most 200 bytes of valid UTF-8
func SanitizeFilename(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r == utf8.RuneError,
			unicode.IsControl(r),
			unicode.Is(unicode.Cf, r), // format chars: bidi overrides, zero-width
			unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r),
			strings.ContainsRune(`/\:*?"<>|`, r):
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), " .")
	if len(s) > maxNameBytes {
		cut := maxNameBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.TrimRight(s[:cut], " .")
	}
	if s == "" {
		return fallbackName
	}
	if s[0] == '-' {
		s = "_" + s[1:]
	}
	if isWindowsDeviceName(s) {
		s = "_" + s
	}
	return s
}

func isWindowsDeviceName(name string) bool {
	stem := strings.ToUpper(name)
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	stem = strings.TrimRight(stem, " ")
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(stem) >= 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) {
		switch stem[3:] {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return true
		}
	}
	return false
}

// RegularOrMissing reports whether path exists. It fails if path exists but
// is not a regular file (a symlink, directory, device, pipe...), so callers
// never write through a link someone planted.
func RegularOrMissing(p string) (exists bool, err error) {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return true, fmt.Errorf("refusing to use %s: not a regular file (%s)", p, fi.Mode().Type())
	}
	return true, nil
}

// WriteFileAtomic writes data to a private temp file in the same
// directory, flushes it to disk, then renames it over path.
func WriteFileAtomic(p string, data []byte) (err error) {
	if _, err := RegularOrMissing(p); err != nil {
		return err
	}
	dir := filepath.Dir(p)
	f, err := os.CreateTemp(dir, ".gonion-tmp-*") // created 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, p); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// syncDir makes a rename durable where the OS supports it (best effort).
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
