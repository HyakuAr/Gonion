package torlaunch

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gonion/internal/fsutil"
)

type Options struct {
	Tor      Candidate
	DataDir  string        // persistent, private; keeps guards and cached directory info
	Timeout  time.Duration // for the whole start-up, including bootstrap
	Progress func(pct int, summary string)
	Bridges  *Bridges // nil: connect to the Tor network directly
}

// Instance is a Tor process owned by gonion. It exits when Close is
// called, when our control connection drops, or when gonion's process
// dies (__OwningControllerProcess).
type Instance struct {
	SocksAddr string
	// VersionStatus is Tor's own verdict on its version from the network
	// consensus: "recommended", "old", "obsolete", "unrecommended", ...
	VersionStatus string

	cmd    *exec.Cmd
	ctl    *control
	exited chan struct{}
	log    *tailLog
	once   sync.Once
}

// DefaultDataDir is <user config dir>/gonion/tor.
func DefaultDataDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "gonion", "tor"), nil
}

func prepareDataDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory (symlink?)", dir)
	}
	return checkDataDir(dir, fi)
}

// Start runs Tor and waits until it has fully connected to the network.
func Start(ctx context.Context, opt Options) (*Instance, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()

	dir := opt.DataDir
	if err := prepareDataDir(dir); err != nil {
		return nil, fmt.Errorf("tor data directory: %w", err)
	}
	portFile := filepath.Join(dir, "gonion-control-port")
	cookieFile := filepath.Join(dir, "gonion-control-cookie")
	torrc := filepath.Join(dir, "gonion-torrc")
	defaults := filepath.Join(dir, "gonion-torrc-defaults")
	_ = os.Remove(portFile)
	// Our own defaults and config files, so a system-wide torrc can never
	// change how this instance behaves. Both are rewritten on every start,
	// so bridges used last time do not linger.
	if err := fsutil.WriteFileAtomic(defaults, []byte("# managed by gonion\n")); err != nil {
		return nil, err
	}
	conf := "# managed by gonion: other settings are passed on the command line\n" + opt.Bridges.torrc()
	if err := fsutil.WriteFileAtomic(torrc, []byte(conf)); err != nil {
		return nil, err
	}

	args := []string{
		"--defaults-torrc", defaults, "-f", torrc,
		"--DataDirectory", dir,
		"--SocksPort", "127.0.0.1:auto IsolateSOCKSAuth",
		"--ControlPort", "127.0.0.1:auto",
		"--ControlPortWriteToFile", portFile,
		"--CookieAuthentication", "1",
		"--CookieAuthFile", cookieFile,
		"--__OwningControllerProcess", strconv.Itoa(os.Getpid()),
		"--ClientOnly", "1",
		"--Log", "notice stdout",
	}
	cmd := exec.Command(opt.Tor.Path, args...)
	cmd.Env = torEnv(opt.Tor)
	cmd.Dir = filepath.Dir(opt.Tor.Path)
	log := &tailLog{max: 30}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting %s: %w", opt.Tor.Path, err)
	}
	inst := &Instance{cmd: cmd, exited: make(chan struct{}), log: log}
	go func() { _ = cmd.Wait(); close(inst.exited) }()

	ok := false
	defer func() {
		if !ok {
			inst.Close()
		}
	}()
	fail := func(format string, a ...any) error {
		msg := fmt.Sprintf(format, a...)
		if tail := log.String(); tail != "" {
			msg += "\nlast Tor messages:\n" + tail
		}
		return errors.New(msg)
	}

	ctlAddr, err := waitPortFile(ctx, portFile, inst.exited)
	if err != nil {
		return nil, fail("%v", err)
	}
	if inst.ctl, err = dialControl(ctx, ctlAddr); err != nil {
		return nil, fail("%v", err)
	}
	cookie, err := readCookie(cookieFile)
	if err != nil {
		return nil, fail("%v", err)
	}
	if _, err := inst.ctl.do("AUTHENTICATE " + hex.EncodeToString(cookie)); err != nil {
		return nil, fail("%v", err)
	}
	// From now on Tor exits as soon as this control connection closes.
	if _, err := inst.ctl.do("TAKEOWNERSHIP"); err != nil {
		return nil, fail("%v", err)
	}
	v, err := inst.ctl.getInfo("net/listeners/socks")
	if err != nil {
		return nil, fail("%v", err)
	}
	if inst.SocksAddr, err = parseListener(v); err != nil {
		return nil, fail("%v", err)
	}

	last := -1
	for {
		phase, err := inst.ctl.getInfo("status/bootstrap-phase")
		if err != nil {
			return nil, fail("%v", err)
		}
		pct, summary := parseBootstrap(phase)
		if pct != last && opt.Progress != nil {
			opt.Progress(pct, summary)
		}
		last = pct
		if pct >= 100 {
			break
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, fail("Tor did not finish connecting within %s (stuck at %d%%: %s)", opt.Timeout, pct, summary)
			}
			return nil, context.Cause(ctx)
		case <-inst.exited:
			return nil, fail("Tor exited while connecting")
		case <-time.After(500 * time.Millisecond):
		}
	}
	if s, err := inst.ctl.getInfo("status/version/current"); err == nil {
		inst.VersionStatus = clean(s)
	}
	ok = true
	return inst, nil
}

// Close stops Tor and waits for it to exit (killing it after 10s).
func (i *Instance) Close() {
	i.once.Do(func() {
		if i.ctl != nil {
			_, _ = i.ctl.do("SIGNAL HALT")
			_ = i.ctl.Close()
		}
		select {
		case <-i.exited:
		case <-time.After(10 * time.Second):
			_ = i.cmd.Process.Kill()
			<-i.exited
		}
	})
}

// Exited is closed when the Tor process ends.
func (i *Instance) Exited() <-chan struct{} { return i.exited }

// waitPortFile waits for Tor to write "PORT=127.0.0.1:N" to path.
func waitPortFile(ctx context.Context, path string, exited <-chan struct{}) (string, error) {
	for {
		if b, err := os.ReadFile(path); err == nil && len(b) < 256 {
			for _, line := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PORT="); ok {
					return parseListener(v)
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("Tor did not open its control port: %w", context.Cause(ctx))
		case <-exited:
			return "", errors.New("Tor exited during start-up")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func readCookie(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading Tor's auth cookie: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("Tor's auth cookie has the wrong length")
	}
	return b, nil
}

// tailLog keeps the last max lines Tor printed, for error messages.
type tailLog struct {
	mu      sync.Mutex
	max     int
	lines   []string
	partial []byte
}

func (t *tailLog) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.partial = append(t.partial, p...)
	for {
		i := strings.IndexByte(string(t.partial), '\n')
		if i < 0 {
			break
		}
		t.lines = append(t.lines, clean(string(t.partial[:i])))
		t.partial = t.partial[i+1:]
		if len(t.lines) > t.max {
			t.lines = t.lines[len(t.lines)-t.max:]
		}
	}
	if len(t.partial) > maxControlLine {
		t.partial = t.partial[:0]
	}
	return len(p), nil
}

func (t *tailLog) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.lines) == 0 {
		return ""
	}
	start := max(len(t.lines)-8, 0)
	return "  " + strings.Join(t.lines[start:], "\n  ")
}
