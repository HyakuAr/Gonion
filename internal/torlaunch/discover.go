// Package torlaunch finds the newest trustworthy Tor installed on this
// machine and runs a private instance of it for gonion.
//
// Discovery never locks in on one binary. Every run it looks at all
// candidates: the one used last time (remembered in the config file), every
// absolute PATH entry, the usual install locations, and whatever Search
// finds on the local disks. It rejects any that fail ownership or
// permission checks, ranks the rest by the version read from the file, and
// runs only the newest to confirm it really is that Tor.
package torlaunch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Candidate is a Tor binary that passed every check.
type Candidate struct {
	Path    string // absolute, symlinks resolved
	Version Version
	Source  string // where it was found
	// Bundled marks Tor Browser's copy on Linux, which needs its own
	// directory on the library path.
	Bundled bool
}

type FindOptions struct {
	Forced     string   // --tor-path: consider only this binary
	Remembered string   // tor-last-used from the config: just one more candidate
	FullScan   string   // tor-found from the config (gonion --find-tor): one more candidate
	Searched   []string // paths from Search
}

// Rejection explains why a binary was not used.
type Rejection struct {
	Path, Reason string
}

// probeVersion runs "tor --version" and readVersion reads the version from
// the file; tests replace them.
var (
	probeVersion = runVersion
	readVersion  = fileVersion
)

func exeName() string {
	if runtime.GOOS == "windows" {
		return "tor.exe"
	}
	return "tor"
}

type pathSource struct{ path, source string }

func candidatePaths(opt FindOptions) []pathSource {
	if opt.Forced != "" {
		return []pathSource{{opt.Forced, "--tor-path"}}
	}
	var out []pathSource
	if opt.Remembered != "" {
		out = append(out, pathSource{opt.Remembered, "last used"})
	}
	if opt.FullScan != "" {
		out = append(out, pathSource{opt.FullScan, "full scan"})
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		// Relative entries (".", "bin") would make the result depend on the
		// current directory, a classic binary-planting trick, so skip them.
		if filepath.IsAbs(dir) {
			out = append(out, pathSource{filepath.Join(dir, exeName()), "PATH"})
		}
	}
	for _, p := range knownLocations() {
		out = append(out, pathSource{p, "known location"})
	}
	for _, p := range opt.Searched {
		out = append(out, pathSource{p, "search"})
	}
	return out
}

func knownLocations() []string {
	home, _ := os.UserHomeDir()
	var list []string
	add := func(base string, parts ...string) {
		if base != "" {
			list = append(list, filepath.Join(append([]string{base}, parts...)...))
		}
	}
	switch runtime.GOOS {
	case "windows":
		tb := []string{"Tor Browser", "Browser", "TorBrowser", "Tor", "tor.exe"}
		for _, base := range []string{filepath.Join(home, "Desktop"), filepath.Join(home, "OneDrive", "Desktop"),
			os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA")} {
			if base == "" {
				continue
			}
			add(base, tb...)                           // Tor Browser
			add(base, "Tor Browser", "tor", "tor.exe") // Tor Expert Bundle
			add(base, "Tor", "tor", "tor.exe")         // Tor Expert Bundle
			add(base, "Tor", "tor.exe")
		}
	case "darwin":
		list = append(list, "/opt/homebrew/bin/tor", "/usr/local/bin/tor", "/opt/local/bin/tor",
			"/Applications/Tor Browser.app/Contents/MacOS/Tor/tor")
		add(home, "Applications", "Tor Browser.app", "Contents", "MacOS", "Tor", "tor")
	default:
		list = append(list, "/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/snap/bin/tor")
		tb := []string{"tor-browser", "Browser", "TorBrowser", "Tor", "tor"}
		add(home, tb...)
		add(home, append([]string{"Desktop"}, tb...)...)
		add(home, append([]string{"Downloads"}, tb...)...)
		add(home, ".local", "share", "torbrowser", "tbb", "x86_64", "tor-browser", "Browser", "TorBrowser", "Tor", "tor")
	}
	return list
}

func sameFileKey(p string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(p)
	}
	return p
}

// Find returns usable candidates, newest first, plus the reasons other
// binaries were rejected (missing files are not reported).
//
// Versions are first read from each file's bytes, without running
// anything. Only the newest is then run ("tor --version"), and it must
// report the same version; if it does not, it is rejected and the next one
// is tried. So of all the binaries on the machine, only the one gonion is
// about to start is ever executed, and binaries older than MinVersion never
// are. found[0] is that confirmed binary; the rest are listed by the
// version read from their files.
func Find(ctx context.Context, opt FindOptions) ([]Candidate, []Rejection) {
	var (
		ranked   []Candidate
		unknown  []Candidate // version could not be read from the file
		rejected []Rejection
		seen     = map[string]bool{}
	)
	for _, ps := range candidatePaths(opt) {
		p := ps.path
		if ps.source == "--tor-path" {
			if abs, err := filepath.Abs(p); err == nil {
				p = abs
			}
		}
		if !filepath.IsAbs(p) {
			rejected = append(rejected, Rejection{p, "not an absolute path"})
			continue
		}
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			if ps.source != "PATH" && ps.source != "known location" && ps.source != "search" {
				rejected = append(rejected, Rejection{p, "not found"})
			}
			continue
		}
		key := sameFileKey(resolved)
		if seen[key] {
			continue
		}
		seen[key] = true

		if err := checkTrusted(resolved); err != nil {
			rejected = append(rejected, Rejection{resolved, err.Error()})
			continue
		}
		c := Candidate{Path: resolved, Source: ps.source,
			Bundled: runtime.GOOS == "linux" && strings.Contains(resolved, "/TorBrowser/Tor/")}
		v, ok := readVersion(resolved)
		if !ok {
			unknown = append(unknown, c)
			continue
		}
		if v.Compare(MinVersion) < 0 {
			rejected = append(rejected, Rejection{resolved, fmt.Sprintf("version %s is older than the minimum %s", v, MinVersion)})
			continue
		}
		c.Version = v
		ranked = append(ranked, c)
	}
	// Newest first. Ties keep discovery order, so the remembered binary wins
	// a tie and the choice stays stable between runs. Binaries whose version
	// could not be read come last, in discovery order.
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].Version.Compare(ranked[j].Version) > 0 })
	ranked = append(ranked, unknown...)

	for i, c := range ranked {
		v, err := confirm(ctx, c)
		if err != nil {
			rejected = append(rejected, Rejection{c.Path, err.Error()})
			continue
		}
		c.Version = v
		// The rest are reported with the version read from their files;
		// the ones whose version is unknown are dropped from the list.
		rest := []Candidate{c}
		for _, o := range ranked[i+1:] {
			if o.Version != (Version{}) {
				rest = append(rest, o)
			}
		}
		return rest, rejected
	}
	return nil, rejected
}

// confirm runs "tor --version" and checks the answer: it must identify as
// Tor, be new enough, and match the version read from the file (if any).
func confirm(ctx context.Context, c Candidate) (Version, error) {
	out, err := probeVersion(ctx, c)
	if err != nil {
		return Version{}, errors.New("running --version failed: " + err.Error())
	}
	v, err := ParseVersionOutput(out)
	if err != nil {
		return Version{}, err
	}
	if c.Version != (Version{}) && v.Compare(c.Version) != 0 {
		return Version{}, fmt.Errorf("reports version %s but the file says %s", v, c.Version)
	}
	if v.Compare(MinVersion) < 0 {
		return Version{}, fmt.Errorf("version %s is older than the minimum %s", v, MinVersion)
	}
	return v, nil
}

// torEnv is the environment for Tor: ours, minus variables that could
// inject code into it, plus Tor Browser's library dir when needed.
func torEnv(c Candidate) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if k == "LD_PRELOAD" || k == "LD_LIBRARY_PATH" || k == "LD_AUDIT" || strings.HasPrefix(k, "DYLD_") {
			continue
		}
		env = append(env, kv)
	}
	if c.Bundled {
		env = append(env, "LD_LIBRARY_PATH="+filepath.Dir(c.Path))
	}
	return env
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func runVersion(ctx context.Context, c Candidate) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Path, "--version")
	cmd.Env = torEnv(c)
	cmd.Dir = filepath.Dir(c.Path)
	out := &limitedBuffer{max: 8 << 10}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", errors.New("timed out")
		}
		return "", err
	}
	return out.buf.String(), nil
}
