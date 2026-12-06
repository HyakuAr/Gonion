package torlaunch

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Version is a Tor release number such as 0.4.8.13 or 0.4.9.1-alpha.
type Version struct {
	Parts [4]int
	Tag   string // "", "rc", "alpha", "dev", ...
}

// MinVersion is the oldest Tor gonion will start. Older series are no
// longer supported by the Tor Project and miss security fixes.
var MinVersion = Version{Parts: [4]int{0, 4, 8, 0}}

func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d.%d", v.Parts[0], v.Parts[1], v.Parts[2], v.Parts[3])
	if v.Tag != "" {
		s += "-" + v.Tag
	}
	return s
}

// tagRank orders pre-releases below the final release of the same number.
func tagRank(tag string) int {
	switch {
	case tag == "":
		return 3
	case strings.HasPrefix(tag, "rc"):
		return 2
	case strings.HasPrefix(tag, "alpha"), strings.HasPrefix(tag, "beta"):
		return 1
	}
	return 0 // dev and anything unknown
}

// Compare returns -1, 0 or 1.
func (v Version) Compare(o Version) int {
	for i := range v.Parts {
		if v.Parts[i] != o.Parts[i] {
			if v.Parts[i] < o.Parts[i] {
				return -1
			}
			return 1
		}
	}
	a, b := tagRank(v.Tag), tagRank(o.Tag)
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ParseVersionOutput reads the first line of "tor --version", e.g.
// "Tor version 0.4.8.13 (git-0123456789abcdef)." Anything else is
// rejected: a binary that does not answer like Tor is not used.
func ParseVersionOutput(out string) (Version, error) {
	line, _, _ := strings.Cut(out, "\n")
	line = strings.TrimSpace(line)
	const prefix = "Tor version "
	if !strings.HasPrefix(line, prefix) {
		return Version{}, fmt.Errorf("does not identify as Tor: %q", truncate(line, 60))
	}
	rest := line[len(prefix):]
	end := strings.IndexAny(rest, " (")
	if end >= 0 {
		rest = rest[:end]
	}
	return parseVersion(strings.TrimSuffix(rest, "."))
}

// parseVersion reads "0.4.8.13" or "0.4.9.1-alpha".
func parseVersion(s string) (Version, error) {
	num, tag, _ := strings.Cut(s, "-")
	fields := strings.Split(num, ".")
	if len(fields) != 4 || len(tag) > 16 {
		return Version{}, fmt.Errorf("unrecognised Tor version %q", truncate(s, 40))
	}
	var v Version
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n > 9999 || len(f) > 4 {
			return Version{}, fmt.Errorf("unrecognised Tor version %q", truncate(s, 40))
		}
		v.Parts[i] = n
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return Version{}, fmt.Errorf("unrecognised Tor version tag %q", tag)
		}
	}
	v.Tag = tag
	return v, nil
}

// maxBinarySize bounds how much of a candidate file is read.
const maxBinarySize = 256 << 20

// fileVersion reads a Tor binary's version from its bytes, without running
// it. Tor embeds its own version string many times (8-12 copies in current
// builds), while other version numbers it mentions (protocol cut-offs,
// known-bad releases) appear once or twice. The most frequent one wins, but
// only if it is clearly ahead; otherwise the version is unknown.
func fileVersion(path string) (Version, bool) {
	f, err := os.Open(path)
	if err != nil {
		return Version{}, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBinarySize+1))
	if err != nil || len(data) > maxBinarySize {
		return Version{}, false
	}
	return versionFromBytes(data)
}

func versionFromBytes(data []byte) (Version, bool) {
	counts := map[string]int{}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 0; i+7 <= len(data); {
		j := bytes.Index(data[i:], []byte("0."))
		if j < 0 {
			break
		}
		start := i + j
		i = start + 1
		if start > 0 && (isDigit(data[start-1]) || data[start-1] == '.') {
			continue
		}
		// Four dot-separated numbers.
		k, ok := start, true
		for part := 0; part < 4 && ok; part++ {
			n := 0
			for k < len(data) && isDigit(data[k]) && n < 5 {
				k++
				n++
			}
			if n == 0 || n == 5 {
				ok = false
			} else if part < 3 {
				if k < len(data) && data[k] == '.' {
					k++
				} else {
					ok = false
				}
			}
		}
		if !ok {
			continue
		}
		end := k
		for _, tag := range []string{"-alpha", "-beta", "-rc", "-dev"} {
			if bytes.HasPrefix(data[end:], []byte(tag)) {
				end += len(tag)
				break
			}
		}
		// Not part of something longer such as 0.4.8.13.2 or 0.4.8.130.
		if end < len(data) && (isDigit(data[end]) || data[end] == '.' && end+1 < len(data) && isDigit(data[end+1])) {
			continue
		}
		// 0.0.x.x is never a Tor release; it is an IP address such as
		// 0.0.0.0, which Tor binaries also contain.
		if !bytes.HasPrefix(data[start:], []byte("0.0.")) {
			counts[string(data[start:end])]++
		}
		i = end
	}
	best, bestN, secondN := "", 0, 0
	for s, n := range counts {
		switch {
		case n > bestN:
			best, secondN, bestN = s, bestN, n
		case n > secondN:
			secondN = n
		}
	}
	if bestN < 3 || bestN < 2*secondN {
		return Version{}, false
	}
	v, err := parseVersion(best)
	return v, err == nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
