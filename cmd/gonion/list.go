package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"gonion/internal/fsutil"
)

const (
	maxListLine = maxURLLen + 1024 // a URL plus its optional fields
	maxSumsSize = 16 << 20
	maxSumsRows = 100_000
)

// listEntry is one line of an --input-list file:
//
//	URL [name=FILE] [sha256=HEX]
//
// Fields are optional and may come in any order. A name with spaces goes
// in double quotes: name="My file.zip".
type listEntry struct {
	line   int
	url    string
	name   string // "" = take the name from the URL
	sha256 string // "" = none given on the line
}

// normalizeSHA256 checks a hex SHA-256 and returns it in lower case.
func normalizeSHA256(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 || strings.Trim(s, "0123456789abcdef") != "" {
		return "", errors.New("a SHA-256 must be 64 hex characters")
	}
	return s, nil
}

// splitFields splits at spaces and tabs; double quotes group a value that
// contains spaces and are removed.
func splitFields(s string) ([]string, error) {
	var (
		out    []string
		cur    strings.Builder
		quoted bool
		have   bool
	)
	for _, r := range s {
		switch {
		case r == '"':
			quoted, have = !quoted, true
		case (r == ' ' || r == '\t') && !quoted:
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if quoted {
		return nil, errors.New("a double quote is not closed")
	}
	if have {
		out = append(out, cur.String())
	}
	return out, nil
}

func parseListLine(n int, line string) (listEntry, error) {
	e := listEntry{line: n}
	if first := strings.Fields(line)[0]; strings.ContainsRune(first, '"') {
		return e, errors.New("the URL must come first and must not be quoted")
	}
	fields, err := splitFields(line)
	if err != nil {
		return e, err
	}
	e.url = fields[0]
	for _, f := range fields[1:] {
		key, val, ok := strings.Cut(f, "=")
		if !ok {
			return e, fmt.Errorf("unexpected %q after the URL (expected name=FILE or sha256=HEX)", truncate(f, 60))
		}
		switch strings.ToLower(key) {
		case "name":
			if e.name != "" {
				return e, errors.New("name= is given twice")
			}
			if val == "" || val == "." || val == ".." || strings.ContainsAny(val, `/\`) {
				return e, fmt.Errorf("name=%q must be a plain file name, not a path", truncate(val, 60))
			}
			e.name = val
		case "sha256":
			if e.sha256 != "" {
				return e, errors.New("sha256= is given twice")
			}
			if e.sha256, err = normalizeSHA256(val); err != nil {
				return e, err
			}
		default:
			return e, fmt.Errorf("unknown field %q (expected name= or sha256=)", truncate(key, 30))
		}
	}
	return e, nil
}

// readURLList reads an --input-list file. Blank lines and lines starting
// with # are skipped. Any malformed line stops everything before the first
// download starts.
func readURLList(p string) ([]listEntry, error) {
	if _, err := fsutil.RegularOrMissing(p); err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var entries []listEntry
	sc := bufio.NewScanner(io.LimitReader(f, 16<<20))
	sc.Buffer(make([]byte, 0, 4096), maxListLine+2)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(entries) == maxBatchURLs {
			return nil, fmt.Errorf("input list has more than %d URLs", maxBatchURLs)
		}
		e, err := parseListLine(n, line)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", p, n, err)
		}
		entries = append(entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s contains no URLs", p)
	}
	return entries, nil
}

// sums holds the hashes of a checksum file, keyed by file name.
type sums struct {
	path      string
	hash      map[string]string
	ambiguous map[string]bool // the same name listed with different hashes
}

// sumsKey turns a name from a checksum file into the name gonion would
// save it as, so the two can be compared.
func sumsKey(name string) string {
	name = strings.ReplaceAll(name, `\`, "/")
	return fsutil.SanitizeFilename(path.Base(name))
}

// readSumsFile reads a checksum file in the format sha256sum writes
// ("HASH  NAME", or "HASH *NAME" for binary mode) or the BSD format
// ("SHA256 (NAME) = HASH"). Entries are matched to downloads by file name,
// never by position.
func readSumsFile(p string) (*sums, error) {
	if _, err := fsutil.RegularOrMissing(p); err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := &sums{path: p, hash: map[string]string{}, ambiguous: map[string]bool{}}
	sc := bufio.NewScanner(io.LimitReader(f, maxSumsSize))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(s.hash)+len(s.ambiguous) >= maxSumsRows {
			return nil, fmt.Errorf("%s has more than %d entries", p, maxSumsRows)
		}
		var hash, name string
		if rest, ok := strings.CutPrefix(line, "SHA256 ("); ok {
			name, hash, ok = strings.Cut(rest, ") = ")
			if !ok {
				return nil, fmt.Errorf("%s line %d: not a checksum line", p, n)
			}
		} else {
			if len(line) < 66 || (line[64] != ' ' && line[64] != '\t') {
				return nil, fmt.Errorf("%s line %d: not a checksum line (expected \"HASH  NAME\")", p, n)
			}
			hash, name = line[:64], strings.TrimPrefix(strings.TrimLeft(line[64:], " \t"), "*")
		}
		if hash, err = normalizeSHA256(hash); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", p, n, err)
		}
		if name == "" {
			return nil, fmt.Errorf("%s line %d: no file name", p, n)
		}
		key := sumsKey(name)
		switch prev, seen := s.hash[key]; {
		case s.ambiguous[key]:
		case seen && prev != hash:
			delete(s.hash, key)
			s.ambiguous[key] = true
		default:
			s.hash[key] = hash
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if len(s.hash)+len(s.ambiguous) == 0 {
		return nil, fmt.Errorf("%s contains no checksums", p)
	}
	return s, nil
}

// job is one resolved download.
type job struct {
	u      *url.URL
	out    string
	sha256 string
}

// buildJobs resolves every entry to a URL, an output path and an expected
// hash, and applies the URL policy, all before anything is downloaded.
// Two entries saving to the same file are refused.
func buildJobs(o *options, entries []listEntry, sumsFile *sums, note func(string, ...any)) ([]job, error) {
	list := o.inputList != ""
	where := func(e listEntry) string {
		if list {
			return fmt.Sprintf("%s line %d: ", o.inputList, e.line)
		}
		return ""
	}
	foldCase := runtime.GOOS == "windows" || runtime.GOOS == "darwin"
	taken := map[string]int{}
	jobs := make([]job, 0, len(entries))
	for _, e := range entries {
		u, err := parseURL(e.url)
		if err != nil {
			return nil, fmt.Errorf("%s%w", where(e), err)
		}
		out := o.output
		if out == "" {
			name := fsutil.NameFromURL(u)
			if e.name != "" {
				name = fsutil.SanitizeFilename(e.name)
				if name != e.name {
					note("%sname %q will be saved as %q", where(e), e.name, name)
				}
			}
			out = filepath.Join(o.outputDir, name)
		}
		key := filepath.Clean(out)
		if foldCase {
			key = strings.ToLower(key)
		}
		if prev, dup := taken[key]; dup {
			return nil, fmt.Errorf("%s%s would be saved as %s, like line %d; give one of them another name with name=",
				where(e), u.Redacted(), out, prev)
		}
		taken[key] = e.line

		sha := e.sha256
		if sha == "" {
			sha = o.sha
		}
		if sumsFile != nil {
			k := sumsKey(filepath.Base(out))
			switch fileSHA, ok := sumsFile.hash[k]; {
			case sumsFile.ambiguous[k] && sha == "":
				return nil, fmt.Errorf("%s%s lists %s twice with different hashes", where(e), sumsFile.path, k)
			case ok && sha == "":
				sha = fileSHA
			case ok && sha != fileSHA:
				note("%s%s: the hash on the line differs from %s; using the one on the line", where(e), k, sumsFile.path)
			case !ok && sha == "":
				note("%s%s is not listed in %s, so it will not be hash-checked", where(e), k, sumsFile.path)
			}
		}
		if err := checkURLPolicy(u, o, sha != ""); err != nil {
			return nil, fmt.Errorf("%s%w", where(e), err)
		}
		jobs = append(jobs, job{u: u, out: out, sha256: sha})
	}
	return jobs, nil
}
