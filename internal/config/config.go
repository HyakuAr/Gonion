// Package config reads gonion's defaults file: one "key = value" per line,
// '#' comments, values optionally in double quotes. The parser is strict:
// unknown or duplicate keys and malformed lines are errors, never ignored.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gonion/internal/fsutil"
)

const (
	maxFileSize = 64 << 10
	maxLineLen  = 4096
	FileName    = ".gonion.conf"
)

// Parse returns key/value pairs. Only keys in allowed are accepted;
// underscores in keys are treated as dashes.
func Parse(r io.Reader, allowed map[string]bool) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(r, maxFileSize+1))
	sc.Buffer(make([]byte, 0, 1024), maxLineLen)
	read, lineNo := 0, 0
	for sc.Scan() {
		lineNo++
		read += len(sc.Bytes()) + 1
		if read > maxFileSize+1 {
			return nil, errors.New("config file too large")
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "_", "-")
		if !allowed[key] {
			return nil, fmt.Errorf("line %d: unknown key %q", lineNo, key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q", lineNo, key)
		}
		val, err := parseValue(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		out[key] = val
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
	}
	return out, nil
}

func parseValue(v string) (string, error) {
	if strings.HasPrefix(v, `"`) {
		end := strings.IndexByte(v[1:], '"')
		if end < 0 {
			return "", errors.New("unterminated quoted value")
		}
		val, rest := v[1:1+end], strings.TrimSpace(v[2+end:])
		if rest != "" && rest[0] != '#' {
			return "", errors.New("unexpected text after quoted value")
		}
		return checkClean(val)
	}
	if i := strings.IndexByte(v, '#'); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if v == "" {
		return "", errors.New("empty value")
	}
	return checkClean(v)
}

func checkClean(v string) (string, error) {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return "", errors.New("control character in value")
		}
	}
	return v, nil
}

// DefaultPath is ~/.gonion.conf, or "" when the home dir is unknown.
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, FileName)
}

// Load reads a config file. When optional is set, a missing file is not
// an error. On Unix, a file others can write is refused, since it could
// silently reroute traffic (e.g. change the SOCKS address).
func Load(path string, optional bool, allowed map[string]bool) (map[string]string, error) {
	exists, err := fsutil.RegularOrMissing(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		if optional {
			return nil, nil
		}
		return nil, fmt.Errorf("config file %s not found", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if runtime.GOOS != "windows" {
		fi, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("config file %s is writable by other users; run: chmod go-w %s", path, path)
		}
	}
	m, err := Parse(f, allowed)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

// SetKey sets `key = "value"` in the config file at path, keeping every
// other line (comments included) unchanged, and creates the file
// (owner-only) if needed. The value cannot contain quotes or control
// characters, so it always round-trips through Parse.
func SetKey(path, key, value string) error {
	if strings.ContainsRune(value, '"') {
		return errors.New("value contains a double quote")
	}
	if _, err := checkClean(value); err != nil {
		return err
	}
	exists, err := fsutil.RegularOrMissing(path)
	if err != nil {
		return err
	}
	var lines []string
	if exists {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(data) > maxFileSize {
			return errors.New("config file too large")
		}
		text := strings.TrimRight(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		if text != "" {
			lines = strings.Split(text, "\n")
		}
	} else {
		lines = []string{"# gonion settings (see: gonion help)"}
	}
	newLine := key + ` = "` + value + `"`
	replaced := false
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' {
			continue
		}
		k, _, ok := strings.Cut(t, "=")
		if ok && strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "_", "-") == key {
			lines[i] = newLine
			replaced = true
		}
	}
	if !replaced {
		lines = append(lines, newLine)
	}
	return fsutil.WriteFileAtomic(path, []byte(strings.Join(lines, "\n")+"\n"))
}
