// Command gonion downloads files over Tor using many circuits at once.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"gonion/internal/config"
	"gonion/internal/fetch"
	"gonion/internal/onion"
	"gonion/internal/torclient"
	"gonion/internal/torlaunch"
)

const version = "0.1.0"

const (
	exitOK        = 0
	exitFail      = 1
	exitUsage     = 2
	exitInterrupt = 130
	maxBatchURLs  = 10_000
	maxURLLen     = 8192
)

const usageText = `gonion %s - fast, private downloads over Tor

Every connection goes through Tor, for .onion sites and normal websites
alike, and each parallel connection uses its own Tor circuit.

USAGE
  gonion download [options] <URL>
  gonion download [options] --input-list <file>
  gonion --find-tor          scan every local disk for Tor and remember the
                             newest in the settings file (takes no options)
  gonion version | help

BEFORE YOU START
  Tor must be installed (Tor Browser, the Tor Expert Bundle or your system's
  tor package). There is nothing to start by hand: gonion uses a Tor that is
  already running (port 9050, then Tor Browser's 9150). If none is running,
  it searches this computer's disks for Tor, starts its own copy of the
  newest version found and stops it on exit (-v lists every Tor found).
  With bridges, gonion always starts its own Tor: a Tor that is already
  running would not use them.

  Put values that contain spaces in double quotes, as in the examples.

SAVING
  -o, --output PATH          save as PATH (default: name taken from the URL)
      --output-dir DIR       folder to save into (default: current folder)
      --input-list FILE      download every URL in FILE, one per line (see
                             DOWNLOAD LISTS below)
      --force                replace a file that already exists

SPEED
  -n, --circuits N           parallel Tor circuits, 1-128 (default 8)
      --stealth              look like one slow visitor instead of many:
                             2 circuits (at most 4), large pieces, random
                             pauses. Slower; see PRIVACY below
      --chunk-size-mb N      average piece size in MiB (default: automatic)
  -r, --retries N            tries per piece before giving up (default 5)
  -t, --timeout SEC          connect / first-response timeout (default 120)
      --stall-timeout SEC    drop a connection idle this long (default 60)

SAFETY
      --sha256 HEX           check the finished file against this hash
      --sha256-file FILE     check each file against the hash listed for its
                             name in FILE (SHA256SUMS, as sha256sum writes)
      --max-size-gb N        refuse files bigger than N GiB (default 100)
      --onion-only           refuse every address that is not .onion
      --allow-insecure-http  allow plain http:// to normal websites. The Tor
                             exit relay can read and alter such downloads,
                             so this is refused unless a SHA-256 is given
      --follow-redirects     follow redirects within the same site
                             (default: refuse all redirects)

TOR CONNECTION
      --socks ADDR           use only the Tor at this SOCKS address
      --tor-path FILE        start this tor binary instead of the newest found
      --no-tor-autostart     never start Tor; fail if none is running
      --skip-tor-check       don't check that --socks is Tor (e.g. for Arti)
      --allow-remote-socks   allow a SOCKS address on another machine
      --verify-isolation     confirm Tor and separate circuits by asking
                             check.torproject.org (one request through Tor)

CENSORED NETWORKS (bridges; used by the Tor that gonion starts)
      --bridge "LINE"        a bridge line from bridges.torproject.org, e.g.
                             "obfs4 IP:PORT FINGERPRINT cert=... iat-mode=0"
                             (repeatable)
      --bridges-file FILE    bridge lines, one per line
      --builtin-bridges NAME the bridges built into Tor Browser: obfs4,
                             snowflake or meek
      --pt-path FILE         transport program (default: lyrebird, found
                             next to tor as Tor Browser ships it)

REQUEST
  -H, --header "Name: value" extra header, e.g. for logins (repeatable)
      --cookie "name=value"  cookie (repeatable)
      --user-agent UA        User-Agent (default: the same as Tor Browser)

OTHER
      --no-resume            keep no resume data or partial files
      --config FILE          settings file (default: ~/.gonion.conf, if present)
  -q, --quiet                print only results and errors
  -v, --verbose              show every retry

DOWNLOAD LISTS
  One URL per line; blank lines and lines starting with # are skipped.
  After the URL, two optional fields, in any order:
    name=FILE                save under this name (in --output-dir)
    sha256=HEX               check the finished file against this hash
  http://<address>.onion/a.zip  name="Tool v2.zip"  sha256=<64 hex>
  Every line is checked before the first download starts. Two lines that
  would save to the same file are refused. With --sha256-file, a file
  without sha256= on its line is checked against the hash listed there for
  its name; a sha256= on the line wins.

RESUMING
  Interrupted or failed? Run the same command again. Unfinished downloads
  are kept as NAME.gonion-part and get their real name only once complete
  and verified.

PRIVACY
  Each circuit leaves Tor at a different exit, but they all fetch the same
  file at the same time, so the server can tell they belong together and
  that one client is using many circuits. Pieces vary in size, are fetched
  in random order and circuits start at random moments, which hides the
  pattern but not the grouping. --stealth uses few circuits that rest
  between pieces: slower, much less conspicuous. -n 1 --stealth uses a
  single circuit and the fewest requests.

SETTINGS FILE
  ~/.gonion.conf, one "key = value" per line. Keys: socks, circuits,
  retries, timeout, stall-timeout, chunk-size-mb, max-size-gb, user-agent,
  onion-only, stealth, tor-path, no-tor-autostart, bridges-file,
  builtin-bridges, pt-path. Command-line options always win.
  gonion also records the Tor it used last as tor-last-used, and
  gonion --find-tor saves its result as tor-found. Both are only hints:
  every run still checks for a newer Tor.

EXAMPLES
  gonion download http://<56-character-address>.onion/file.zip
  gonion download -n 16 https://example.com/big.iso
  gonion download --sha256 <hex> http://example.com/file.tar.gz
  gonion download --input-list urls.txt --output-dir downloads
  gonion download --stealth http://<56-character-address>.onion/file.zip
  gonion download --builtin-bridges snowflake https://example.com/file.zip

EXIT CODES
  0 success, 1 download failed, 2 invalid command line, 130 interrupted
`

const shortUsage = `usage: gonion download [options] <URL>
       gonion download [options] --input-list <file>
Run "gonion help" for all options and examples.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, shortUsage)
		return exitUsage
	}
	switch args[0] {
	case "download", "dl":
		return runDownload(args[1:], stdout, stderr)
	case "--find-tor":
		return runFindTor(args[1:], stdout, stderr)
	case "version", "--version", "-version":
		fmt.Fprintln(stdout, "gonion", version)
		return exitOK
	case "help", "-h", "--help", "-help":
		fmt.Fprintf(stdout, usageText, version)
		return exitOK
	}
	fmt.Fprintf(stderr, "gonion: unknown command %q (try: gonion help)\n", args[0])
	return exitUsage
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ", ") }
func (s *stringList) Set(v string) error {
	if len(*s) >= 64 {
		return errors.New("too many values")
	}
	*s = append(*s, v)
	return nil
}

type options struct {
	output, outputDir, inputList, socks, userAgent, sha, configPath       string
	circuits, retries, timeout, stall, chunkMB                            int
	maxGB                                                                 int64
	headers, cookies                                                      stringList
	follow, verifyIsolation, allowRemote, noResume, force, quiet, verbose bool
	allowInsecureHTTP, onionOnly, skipTorCheck                            bool

	torPath, torLastUsed, torFound, configFile string
	noTorAutostart, socksExplicit              bool

	stealth bool
	cliSet  map[string]bool // long names of the flags given on the command line

	bridges                             stringList
	bridgesFile, builtinBridges, ptPath string
	sha256File                          string // checksum file, matched to downloads by name
}

// bridgeOptions gathers --bridge and --bridges-file lines.
func (o *options) bridgeOptions() (torlaunch.BridgeOptions, error) {
	b := torlaunch.BridgeOptions{Lines: slices.Clone(o.bridges), Builtin: o.builtinBridges, PTPath: o.ptPath}
	if o.bridgesFile != "" {
		lines, err := torlaunch.ReadBridgesFile(o.bridgesFile)
		if err != nil {
			return b, fmt.Errorf("--bridges-file: %w", err)
		}
		b.Lines = append(b.Lines, lines...)
	}
	for _, l := range b.Lines {
		if _, _, err := torlaunch.ParseBridgeLine(l); err != nil {
			return b, fmt.Errorf("bad bridge line: %w", err)
		}
	}
	return b, nil
}

// Stealth mode limits: a handful of circuits at most, each starting at a
// random moment and resting between units.
const (
	stealthCircuits    = 2
	maxStealthCircuits = 4
	stealthStartJitter = 20 * time.Second
	stealthPauseMin    = 5 * time.Second
	stealthPauseMax    = 30 * time.Second
	normalStartJitter  = 3 * time.Second
)

var aliases = map[string]string{"o": "output", "n": "circuits", "r": "retries", "t": "timeout", "H": "header", "q": "quiet", "v": "verbose"}

// Keys allowed in the config file. Everything security-sensitive that is
// per-download (headers, cookies, output paths) is deliberately absent.
var configKeys = map[string]bool{
	"socks": true, "circuits": true, "retries": true, "timeout": true,
	"stall-timeout": true, "chunk-size-mb": true, "max-size-gb": true, "user-agent": true,
	"onion-only": true, "tor-path": true, "no-tor-autostart": true, "stealth": true,
	"bridges-file": true, "builtin-bridges": true, "pt-path": true,
	"tor-last-used": true, // written by gonion itself; only a hint
	"tor-found":     true, // written by gonion --find-tor; also only a hint
}

func newFlagSet(o *options, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintf(stderr, usageText, version) }
	str := func(p *string, name, def string, short ...string) {
		fs.StringVar(p, name, def, "")
		for _, s := range short {
			fs.StringVar(p, s, def, "")
		}
	}
	num := func(p *int, name string, def int, short ...string) {
		fs.IntVar(p, name, def, "")
		for _, s := range short {
			fs.IntVar(p, s, def, "")
		}
	}
	boolean := func(p *bool, name string, short ...string) {
		fs.BoolVar(p, name, false, "")
		for _, s := range short {
			fs.BoolVar(p, s, false, "")
		}
	}
	str(&o.output, "output", "", "o")
	str(&o.outputDir, "output-dir", "")
	str(&o.inputList, "input-list", "")
	str(&o.socks, "socks", "127.0.0.1:9050")
	str(&o.userAgent, "user-agent", "")
	str(&o.sha, "sha256", "")
	str(&o.sha256File, "sha256-file", "")
	str(&o.configPath, "config", "")
	num(&o.circuits, "circuits", 8, "n")
	num(&o.retries, "retries", 5, "r")
	num(&o.timeout, "timeout", 120, "t")
	num(&o.stall, "stall-timeout", 60)
	num(&o.chunkMB, "chunk-size-mb", 0)
	fs.Int64Var(&o.maxGB, "max-size-gb", 100, "")
	fs.Var(&o.headers, "header", "")
	fs.Var(&o.headers, "H", "")
	fs.Var(&o.cookies, "cookie", "")
	boolean(&o.follow, "follow-redirects")
	boolean(&o.verifyIsolation, "verify-isolation")
	boolean(&o.allowRemote, "allow-remote-socks")
	boolean(&o.noResume, "no-resume")
	boolean(&o.force, "force")
	boolean(&o.quiet, "quiet", "q")
	boolean(&o.verbose, "verbose", "v")
	boolean(&o.allowInsecureHTTP, "allow-insecure-http")
	boolean(&o.onionOnly, "onion-only")
	boolean(&o.skipTorCheck, "skip-tor-check")
	str(&o.torPath, "tor-path", "")
	boolean(&o.noTorAutostart, "no-tor-autostart")
	boolean(&o.stealth, "stealth")
	fs.Var(&o.bridges, "bridge", "")
	str(&o.bridgesFile, "bridges-file", "")
	str(&o.builtinBridges, "builtin-bridges", "")
	str(&o.ptPath, "pt-path", "")
	return fs
}

// parseArgs lets flags appear before or after the URL; "--" ends flags.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return nil, err
		}
		left := fs.Args()
		if consumed := len(rest) - len(left); consumed > 0 && rest[consumed-1] == "--" {
			return append(positional, left...), nil
		}
		if len(left) == 0 {
			return positional, nil
		}
		positional = append(positional, left[0])
		rest = left[1:]
	}
}

func (o *options) validate() error {
	switch {
	case o.circuits < 1 || o.circuits > 128:
		return errors.New("--circuits must be 1..128")
	case o.stealth && o.circuits > maxStealthCircuits:
		return fmt.Errorf("--stealth uses at most %d circuits; lower --circuits or drop --stealth", maxStealthCircuits)
	case o.retries < 1 || o.retries > 100:
		return errors.New("--retries must be 1..100")
	case o.timeout < 5 || o.timeout > 3600:
		return errors.New("--timeout must be 5..3600 seconds")
	case o.stall < 5 || o.stall > 3600:
		return errors.New("--stall-timeout must be 5..3600 seconds")
	case o.chunkMB < 0 || o.chunkMB > 4096:
		return errors.New("--chunk-size-mb must be 0 (auto)..4096")
	case o.maxGB < 1 || o.maxGB > 1<<20:
		return errors.New("--max-size-gb must be 1..1048576")
	case o.quiet && o.verbose:
		return errors.New("--quiet and --verbose cannot be combined")
	case o.onionOnly && o.verifyIsolation:
		return errors.New("--verify-isolation contacts check.torproject.org, which --onion-only forbids")
	case o.torPath != "" && o.noTorAutostart:
		return errors.New("--tor-path and --no-tor-autostart cannot be combined")
	case o.torPath != "" && (o.socksExplicit || o.skipTorCheck):
		return errors.New("--tor-path starts a private Tor, so it cannot be combined with --socks or --skip-tor-check")
	case o.usesBridges() && (o.socksExplicit || o.skipTorCheck || o.noTorAutostart):
		return errors.New("bridges are used by the Tor that gonion starts, so they cannot be combined with --socks, --skip-tor-check or --no-tor-autostart")
	case o.ptPath != "" && !o.usesBridges():
		return errors.New("--pt-path only matters with --bridge, --bridges-file or --builtin-bridges")
	case o.builtinBridges != "" && strings.Trim(strings.ToLower(o.builtinBridges), "abcdefghijklmnopqrstuvwxyz0123456789_-") != "":
		return errors.New("--builtin-bridges takes a name such as obfs4, snowflake or meek")
	case o.sha != "" && o.inputList != "":
		return errors.New("--sha256 checks one file, so it cannot be used with --input-list; put sha256=HEX on each line or use --sha256-file")
	case o.sha != "" && o.sha256File != "":
		return errors.New("--sha256 and --sha256-file cannot be combined")
	case o.userAgent != "" && !torclient.ValidHeaderValue(o.userAgent):
		return errors.New("--user-agent contains control characters")
	}
	if o.sha != "" {
		sha, err := normalizeSHA256(o.sha)
		if err != nil {
			return fmt.Errorf("--sha256: %w", err)
		}
		o.sha = sha
	}
	return torclient.ValidateSocksAddr(o.socks, o.allowRemote)
}

// applyStealth gives stealth mode its default circuit count, unless
// --circuits was given on the command line (a settings-file value, meant
// for normal downloads, is ignored).
func (o *options) applyStealth() {
	if o.stealth && !o.cliSet["circuits"] {
		o.circuits = stealthCircuits
	}
}

func (o *options) usesBridges() bool {
	return len(o.bridges) > 0 || o.bridgesFile != "" || o.builtinBridges != ""
}

func applyConfig(fs *flag.FlagSet, o *options) error {
	path, optional := o.configPath, false
	if path == "" {
		path, optional = config.DefaultPath(), true
	}
	o.configFile = path
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		name := f.Name
		if long, ok := aliases[name]; ok {
			name = long
		}
		set[name] = true
	})
	o.cliSet = set
	defer func() {
		fs.Visit(func(f *flag.Flag) { o.socksExplicit = o.socksExplicit || f.Name == "socks" })
	}()
	if path == "" {
		return nil
	}
	values, err := config.Load(path, optional, configKeys)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	for k, v := range values {
		switch k {
		case "tor-last-used":
			o.torLastUsed = v
			continue
		case "tor-found":
			o.torFound = v
			continue
		}
		if set[k] {
			continue // command-line flags always win
		}
		if err := fs.Set(k, v); err != nil {
			return fmt.Errorf("config: %s: %w", k, err)
		}
	}
	return nil
}

// parseURL accepts only absolute http(s) URLs without embedded credentials.
func parseURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > maxURLLen {
		return nil, errors.New("URL too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("bad URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (only http and https)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("URL has no host")
	}
	if u.User != nil {
		return nil, errors.New("credentials inside the URL are not allowed; use -H \"Authorization: ...\"")
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

// checkURLPolicy applies the privacy rules: onion addresses must be valid
// v3 addresses, --onion-only forbids everything else, and plain HTTP to a
// normal website (readable and alterable by the exit relay) needs either
// a hash to verify or an explicit opt-in.
func checkURLPolicy(u *url.URL, o *options, hashed bool) error {
	host := u.Hostname()
	if onion.IsOnion(host) {
		if err := onion.Validate(host); err != nil {
			return fmt.Errorf("%s: %w", u.Redacted(), err)
		}
		return nil
	}
	if o.onionOnly {
		return fmt.Errorf("%s is not a .onion address (--onion-only)", u.Redacted())
	}
	if u.Scheme == "http" && !hashed && !o.allowInsecureHTTP {
		return fmt.Errorf("%s uses plain http:// to a normal website, which the Tor exit relay can read and alter; "+
			"use https://, give a SHA-256 to check, or pass --allow-insecure-http", u.Redacted())
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func runDownload(args []string, stdout, stderr io.Writer) int {
	var o options
	fs := newFlagSet(&o, stderr)
	positional, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "gonion: "+format+"\n", a...)
		return exitUsage
	}
	if err := applyConfig(fs, &o); err != nil {
		return usageErr("%v", err)
	}
	o.applyStealth()
	if err := o.validate(); err != nil {
		return usageErr("%v", err)
	}

	infof := func(format string, a ...any) { fmt.Fprintf(stderr, "[*] "+format+"\n", a...) }
	if o.quiet {
		infof = nil
	}
	note := func(format string, a ...any) {
		if infof != nil {
			infof(format, a...)
		}
	}

	var entries []listEntry
	switch {
	case o.inputList != "" && len(positional) > 0:
		return usageErr("give either a URL or --input-list, not both")
	case o.inputList != "":
		if o.output != "" {
			return usageErr("--output cannot be used with --input-list; use --output-dir, or name= on a line")
		}
		if entries, err = readURLList(o.inputList); err != nil {
			return usageErr("%v", err)
		}
	case len(positional) == 1:
		entries = []listEntry{{url: positional[0]}}
	case len(positional) == 0:
		return usageErr("missing URL (see: gonion help)")
	default:
		return usageErr("too many arguments: %q", positional[1:])
	}
	var sumsFile *sums
	if o.sha256File != "" {
		if sumsFile, err = readSumsFile(o.sha256File); err != nil {
			return usageErr("--sha256-file: %v", err)
		}
	}
	jobs, err := buildJobs(&o, entries, sumsFile, note)
	if err != nil {
		return usageErr("%v", err)
	}

	extra := http.Header{}
	for _, h := range o.headers {
		if err := torclient.AddHeader(extra, h); err != nil {
			return usageErr("%v", err)
		}
	}
	for _, c := range o.cookies {
		if err := torclient.AddCookie(extra, c); err != nil {
			return usageErr("%v", err)
		}
	}

	var logf func(string, ...any)
	if o.verbose {
		logf = func(format string, a ...any) { fmt.Fprintf(stderr, "[v] "+format+"\n", a...) }
	}
	var progressOut io.Writer
	if !o.quiet && isTerminal(os.Stderr) && stderr == io.Writer(os.Stderr) {
		progressOut = stderr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	bridgeOpts, err := o.bridgeOptions()
	if err != nil {
		return usageErr("%v", err)
	}
	socks, torInst, err := resolveTor(ctx, &o, bridgeOpts, infof, progressOut, stderr)
	if err != nil {
		if ctx.Err() != nil {
			fmt.Fprintln(stderr, "\n[!] interrupted")
			return exitInterrupt
		}
		fmt.Fprintf(stderr, "[-] %v\n", err)
		return exitFail
	}
	if torInst != nil {
		defer torInst.Close()
	}

	clientCfg := &torclient.Config{
		SocksAddr:       socks,
		Timeout:         time.Duration(o.timeout) * time.Second,
		FollowRedirects: o.follow,
		UserAgent:       o.userAgent,
		Extra:           extra,
	}

	if o.verifyIsolation {
		if infof != nil {
			infof("checking that the SOCKS port is Tor and circuits are isolated...")
		}
		vctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		err := clientCfg.VerifyIsolation(vctx)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "[-] isolation check failed: %v\n", err)
			return exitFail
		}
		if infof != nil {
			infof("isolation check passed")
		}
	}

	failures := 0
	for i, jb := range jobs {
		u, out := jb.u, jb.out
		if infof != nil {
			if len(jobs) > 1 {
				infof("(%d/%d) %s", i+1, len(jobs), u.Redacted())
			}
			if u.Scheme == "http" && !onion.IsOnion(u.Hostname()) && jb.sha256 == "" {
				infof("warning: plain http:// download allowed by --allow-insecure-http; the Tor exit relay can read and alter it")
			}
		}
		if dir := filepath.Dir(out); dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				fmt.Fprintf(stderr, "[-] %v\n", err)
				failures++
				continue
			}
		}
		if o.stealth && infof != nil && i == 0 {
			infof("stealth mode: %d circuit(s), large pieces, random pauses between requests", o.circuits)
		}
		opts := fetch.Options{
			Client:      clientCfg,
			Workers:     o.circuits,
			Retries:     o.retries,
			Stall:       time.Duration(o.stall) * time.Second,
			Logf:        logf,
			StartJitter: normalStartJitter,
		}
		if o.stealth {
			opts.StartJitter, opts.PauseMin, opts.PauseMax = stealthStartJitter, stealthPauseMin, stealthPauseMax
		}
		s := &fetch.Settings{
			Options:   opts,
			Stealth:   o.stealth,
			URL:       u.String(),
			Output:    out,
			Force:     o.force,
			NoResume:  o.noResume,
			ChunkSize: int64(o.chunkMB) << 20,
			MaxSize:   o.maxGB << 30,
			SHA256:    jb.sha256,
			Progress:  progressOut,
			Infof:     infof,
		}
		err := fetch.Download(ctx, s)
		if ctx.Err() != nil {
			if o.noResume {
				fmt.Fprintln(stderr, "\n[!] interrupted")
			} else {
				fmt.Fprintln(stderr, "\n[!] interrupted; progress is saved, run the same command again to resume")
			}
			return exitInterrupt
		}
		if err != nil {
			fmt.Fprintf(stderr, "[-] %s: %v\n", out, err)
			failures++
			continue
		}
		fmt.Fprintf(stdout, "[+] saved %s\n", out)
	}
	if len(jobs) > 1 {
		fmt.Fprintf(stdout, "[=] %d succeeded, %d failed\n", len(jobs)-failures, failures)
	}
	if failures > 0 {
		return exitFail
	}
	return exitOK
}
