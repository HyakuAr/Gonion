// Command gonion downloads files over Tor using many circuits at once.
package main

import (
	"bufio"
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
	"strings"
	"syscall"
	"time"

	"gonion/internal/config"
	"gonion/internal/fetch"
	"gonion/internal/fsutil"
	"gonion/internal/onion"
	"gonion/internal/torclient"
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
  gonion version | help

BEFORE YOU START
  Tor must be running. gonion connects to 127.0.0.1:9050 (the Tor service)
  and checks that it really is Tor. Using Tor Browser instead? Keep it open
  and add:  --socks 127.0.0.1:9150

SAVING
  -o, --output PATH          save as PATH (default: name taken from the URL)
      --output-dir DIR       folder to save into (default: current folder)
      --input-list FILE      download every URL in FILE, one per line
      --force                replace a file that already exists

SPEED
  -n, --circuits N           parallel Tor circuits, 1-128 (default 8)
      --chunk-size-mb N      piece size in MiB (default: automatic)
  -r, --retries N            tries per piece before giving up (default 5)
  -t, --timeout SEC          connect / first-response timeout (default 120)
      --stall-timeout SEC    drop a connection idle this long (default 60)

SAFETY
      --sha256 HEX           check the finished file against this hash
      --max-size-gb N        refuse files bigger than N GiB (default 100)
      --onion-only           refuse every address that is not .onion
      --allow-insecure-http  allow plain http:// to normal websites. The Tor
                             exit relay can read and alter such downloads,
                             so this is refused unless --sha256 is given
      --follow-redirects     follow redirects within the same site
                             (default: refuse all redirects)

TOR CONNECTION
      --socks ADDR           Tor SOCKS address (default 127.0.0.1:9050)
      --skip-tor-check       don't check that ADDR is Tor (e.g. for Arti)
      --allow-remote-socks   allow a SOCKS address on another machine
      --verify-isolation     confirm Tor and separate circuits by asking
                             check.torproject.org (one request through Tor)

REQUEST
  -H, --header 'Name: value' extra header, e.g. for logins (repeatable)
      --cookie 'name=value'  cookie (repeatable)
      --user-agent UA        User-Agent (default: the same as Tor Browser)

OTHER
      --no-resume            keep no resume data or partial files
      --config FILE          settings file (default: ~/.gonion.conf, if present)
  -q, --quiet                print only results and errors
  -v, --verbose              show every retry

RESUMING
  Interrupted or failed? Run the same command again. Unfinished downloads
  are kept as NAME.gonion-part and get their real name only once complete
  and verified.

SETTINGS FILE
  ~/.gonion.conf, one "key = value" per line. Keys: socks, circuits,
  retries, timeout, stall-timeout, chunk-size-mb, max-size-gb, user-agent,
  onion-only. Command-line options always win.

EXAMPLES
  gonion download http://<56-character-address>.onion/file.zip
  gonion download --socks 127.0.0.1:9150 -n 16 https://example.com/big.iso
  gonion download --sha256 <hex> http://example.com/file.tar.gz
  gonion download --input-list urls.txt --output-dir downloads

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
}

var aliases = map[string]string{"o": "output", "n": "circuits", "r": "retries", "t": "timeout", "H": "header", "q": "quiet", "v": "verbose"}

// Keys allowed in the config file. Everything security-sensitive that is
// per-download (headers, cookies, output paths) is deliberately absent.
var configKeys = map[string]bool{
	"socks": true, "circuits": true, "retries": true, "timeout": true,
	"stall-timeout": true, "chunk-size-mb": true, "max-size-gb": true, "user-agent": true,
	"onion-only": true,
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
	case o.sha != "" && o.inputList != "":
		return errors.New("--sha256 checks one file, so it cannot be used with --input-list")
	case o.userAgent != "" && !torclient.ValidHeaderValue(o.userAgent):
		return errors.New("--user-agent contains control characters")
	}
	if o.sha != "" {
		o.sha = strings.ToLower(strings.TrimSpace(o.sha))
		if len(o.sha) != 64 || strings.Trim(o.sha, "0123456789abcdef") != "" {
			return errors.New("--sha256 must be 64 hex characters")
		}
	}
	return torclient.ValidateSocksAddr(o.socks, o.allowRemote)
}

func applyConfig(fs *flag.FlagSet, o *options) error {
	path, optional := o.configPath, false
	if path == "" {
		path, optional = config.DefaultPath(), true
		if path == "" {
			return nil
		}
	}
	values, err := config.Load(path, optional, configKeys)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		name := f.Name
		if long, ok := aliases[name]; ok {
			name = long
		}
		set[name] = true
	})
	for k, v := range values {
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
		return nil, errors.New("credentials inside the URL are not allowed; use -H 'Authorization: ...'")
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

// checkURLPolicy applies the privacy rules: onion addresses must be valid
// v3 addresses, --onion-only forbids everything else, and plain HTTP to a
// normal website (readable and alterable by the exit relay) needs either
// a hash to verify or an explicit opt-in.
func checkURLPolicy(u *url.URL, o *options) error {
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
	if u.Scheme == "http" && o.sha == "" && !o.allowInsecureHTTP {
		return fmt.Errorf("%s uses plain http:// to a normal website, which the Tor exit relay can read and alter; "+
			"use https://, give --sha256, or pass --allow-insecure-http", u.Redacted())
	}
	return nil
}

func readURLList(path string) ([]string, error) {
	if _, err := fsutil.RegularOrMissing(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var urls []string
	sc := bufio.NewScanner(io.LimitReader(f, 16<<20))
	sc.Buffer(make([]byte, 0, 4096), maxURLLen+2)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(urls) == maxBatchURLs {
			return nil, fmt.Errorf("input list has more than %d URLs", maxBatchURLs)
		}
		urls = append(urls, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(urls) == 0 {
		return nil, fmt.Errorf("%s contains no URLs", path)
	}
	return urls, nil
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
	if err := o.validate(); err != nil {
		return usageErr("%v", err)
	}

	var rawURLs []string
	switch {
	case o.inputList != "" && len(positional) > 0:
		return usageErr("give either a URL or --input-list, not both")
	case o.inputList != "":
		if o.output != "" {
			return usageErr("--output cannot be used with --input-list; use --output-dir")
		}
		if rawURLs, err = readURLList(o.inputList); err != nil {
			return usageErr("%v", err)
		}
	case len(positional) == 1:
		rawURLs = positional
	case len(positional) == 0:
		return usageErr("missing URL (see: gonion help)")
	default:
		return usageErr("too many arguments: %q", positional[1:])
	}
	urls := make([]*url.URL, len(rawURLs))
	for i, raw := range rawURLs {
		if urls[i], err = parseURL(raw); err != nil {
			return usageErr("%v", err)
		}
		if err := checkURLPolicy(urls[i], &o); err != nil {
			return usageErr("%v", err)
		}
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

	infof := func(format string, a ...any) { fmt.Fprintf(stderr, "[*] "+format+"\n", a...) }
	if o.quiet {
		infof = nil
	}
	var logf func(string, ...any)
	if o.verbose {
		logf = func(format string, a ...any) { fmt.Fprintf(stderr, "[v] "+format+"\n", a...) }
	}
	var progressOut io.Writer
	if !o.quiet && isTerminal(os.Stderr) && stderr == io.Writer(os.Stderr) {
		progressOut = stderr
	}

	clientCfg := &torclient.Config{
		SocksAddr:       o.socks,
		Timeout:         time.Duration(o.timeout) * time.Second,
		FollowRedirects: o.follow,
		UserAgent:       o.userAgent,
		Extra:           extra,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !o.skipTorCheck {
		if err := torclient.CheckIsTor(ctx, o.socks); err != nil {
			fmt.Fprintf(stderr, "[-] %v\n", err)
			return exitFail
		}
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
	for i, u := range urls {
		out := o.output
		if out == "" {
			out = filepath.Join(o.outputDir, fsutil.NameFromURL(u))
		}
		if infof != nil {
			if len(urls) > 1 {
				infof("(%d/%d) %s", i+1, len(urls), u.Redacted())
			}
			if u.Scheme == "http" && !onion.IsOnion(u.Hostname()) && o.sha == "" {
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
		s := &fetch.Settings{
			Options: fetch.Options{
				Client:  clientCfg,
				Workers: o.circuits,
				Retries: o.retries,
				Stall:   time.Duration(o.stall) * time.Second,
				Logf:    logf,
			},
			URL:       u.String(),
			Output:    out,
			Force:     o.force,
			NoResume:  o.noResume,
			ChunkSize: int64(o.chunkMB) << 20,
			MaxSize:   o.maxGB << 30,
			SHA256:    o.sha,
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
	if len(urls) > 1 {
		fmt.Fprintf(stdout, "[=] %d succeeded, %d failed\n", len(urls)-failures, failures)
	}
	if failures > 0 {
		return exitFail
	}
	return exitOK
}
