package torlaunch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// BridgeOptions are the user's bridge choices for a Tor gonion starts.
type BridgeOptions struct {
	Lines   []string // bridge lines, as given by bridges.torproject.org
	Builtin string   // a built-in set from pt_config.json: obfs4, snowflake, meek...
	PTPath  string   // transport program to run for every transport used
}

// Enabled reports whether any bridge option was given.
func (o BridgeOptions) Enabled() bool { return len(o.Lines) > 0 || o.Builtin != "" }

// Bridges is a checked bridge setup, ready to be written into Tor's
// configuration.
type Bridges struct {
	Lines   []string // "Bridge" values
	Plugins []string // "ClientTransportPlugin" values
}

const (
	maxBridgeLine = 4096
	maxBridges    = 256
	maxPTConfig   = 1 << 20
)

// ptDirNames are the transport folders found next to tor: Tor Browser and
// the Expert Bundle use pluggable_transports, older Tor Browser releases
// PluggableTransports.
var ptDirNames = []string{"pluggable_transports", "PluggableTransports"}

// Programs that can run a transport when there is no pt_config.json to
// say which one does, in order of preference. lyrebird is obfs4proxy's
// successor and also speaks snowflake, meek and webtunnel.
var ptPrograms = map[string][]string{
	"obfs4":     {"lyrebird", "obfs4proxy"},
	"obfs3":     {"lyrebird", "obfs4proxy"},
	"meek_lite": {"lyrebird", "obfs4proxy"},
	"webtunnel": {"lyrebird"},
	"snowflake": {"lyrebird", "snowflake-client"},
}

// ParseBridgeLine checks a bridge line and returns it in canonical form
// with its transport name ("" for a plain bridge). The accepted shape is
// "[transport] IP:port [fingerprint] [key=value ...]", optionally
// prefixed by the word "Bridge".
func ParseBridgeLine(raw string) (line, transport string, err error) {
	if len(raw) > maxBridgeLine {
		return "", "", errors.New("bridge line is too long")
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; (c < 0x20 && c != '\t') || c > 0x7e {
			return "", "", errors.New("bridge line contains control or non-ASCII characters")
		}
	}
	f := strings.Fields(raw)
	if len(f) > 0 && strings.EqualFold(f[0], "Bridge") {
		f = f[1:]
	}
	if len(f) == 0 {
		return "", "", errors.New("empty bridge line")
	}
	if !isAddrPort(f[0]) {
		transport = f[0]
		if !isTransportName(transport) {
			return "", "", fmt.Errorf("%q is neither an IP:port address nor a transport name", transport)
		}
		f = f[1:]
		if len(f) == 0 || !isAddrPort(f[0]) {
			return "", "", fmt.Errorf("%s bridge line needs an IP:port address after the transport name", transport)
		}
	}
	for i, field := range f[1:] {
		if i == 0 && isFingerprint(field) {
			continue
		}
		if k, _, ok := strings.Cut(field, "="); !ok || k == "" {
			return "", "", fmt.Errorf("unexpected %q in bridge line (expected a fingerprint or key=value)", field)
		}
	}
	if transport != "" {
		f = append([]string{transport}, f...)
	}
	return strings.Join(f, " "), transport, nil
}

func isAddrPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || net.ParseIP(host) == nil {
		return false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	return err == nil && p > 0
}

func isTransportName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func isFingerprint(s string) bool {
	s = strings.TrimPrefix(s, "$")
	return len(s) == 40 && strings.Trim(strings.ToUpper(s), "0123456789ABCDEF") == ""
}

// ReadBridgesFile reads one bridge line per line; blank lines and lines
// starting with # are skipped.
func ReadBridgesFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBridges*maxBridgeLine+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBridges*maxBridgeLine {
		return nil, fmt.Errorf("%s is too large for a bridge list", path)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		lines = append(lines, l)
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("%s contains no bridge lines", path)
	}
	return lines, nil
}

type ptConfig struct {
	PluggableTransports map[string]string   `json:"pluggableTransports"`
	Bridges             map[string][]string `json:"bridges"`
}

// findPTDir returns the transport folder next to the tor binary, if any.
func findPTDir(torDir string) string {
	for _, name := range ptDirNames {
		d := filepath.Join(torDir, name)
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return d
		}
	}
	return ""
}

func loadPTConfig(ptDir string) (*ptConfig, error) {
	if ptDir == "" {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(ptDir, "pt_config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPTConfig+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPTConfig {
		return nil, errors.New("pt_config.json is unexpectedly large")
	}
	var c ptConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("pt_config.json: %w", err)
	}
	return &c, nil
}

// BuiltinNames lists the built-in bridge sets in pt_config.json.
func (c *ptConfig) builtinNames() []string {
	var names []string
	for k := range c.Bridges {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// BuiltinBridges returns a built-in bridge set (obfs4, snowflake, meek...)
// from the first pt_config.json found beside one of tors. Older Tor
// Browser layouts have none, so any install may supply the list; bridge
// lines are data, and the transport program still comes from the Tor
// that is started.
func BuiltinBridges(tors []Candidate, name string) ([]string, error) {
	var first *ptConfig
	for _, tor := range tors {
		cfg, err := loadPTConfig(findPTDir(filepath.Dir(tor.Path)))
		if err != nil || cfg == nil || len(cfg.Bridges) == 0 {
			continue
		}
		if first == nil {
			first = cfg
		}
		if set, ok := cfg.Bridges[name]; ok && len(set) > 0 {
			return set, nil
		}
		// "meek" is the familiar name of the "meek-azure" set.
		for _, n := range cfg.builtinNames() {
			if strings.HasPrefix(n, name+"-") && len(cfg.Bridges[n]) > 0 {
				return cfg.Bridges[n], nil
			}
		}
	}
	if first == nil {
		return nil, errors.New("built-in bridges come from the pt_config.json that Tor Browser and the Tor Expert Bundle keep next to tor, and no Tor found here has one; " +
			"get bridge lines from https://bridges.torproject.org and pass them with --bridge or --bridges-file")
	}
	return nil, fmt.Errorf("no built-in %q bridges; available: %s", name, strings.Join(first.builtinNames(), ", "))
}

// PrepareBridges resolves the bridge lines and finds a transport program
// for every transport they use. Transport programs are looked for next to
// tor (as Tor Browser and the Expert Bundle ship them), then on PATH;
// --pt-path overrides both.
func PrepareBridges(tor Candidate, o BridgeOptions) (*Bridges, error) {
	torDir := filepath.Dir(tor.Path)
	ptDir := findPTDir(torDir)
	cfg, err := loadPTConfig(ptDir)
	if err != nil {
		return nil, err
	}

	raw := slices.Clone(o.Lines)
	if o.Builtin != "" {
		set, err := BuiltinBridges([]Candidate{tor}, o.Builtin)
		if err != nil {
			return nil, err
		}
		raw = append(raw, set...)
	}
	if len(raw) == 0 {
		return nil, errors.New("no bridge lines given")
	}
	if len(raw) > maxBridges {
		return nil, fmt.Errorf("too many bridges (%d, at most %d)", len(raw), maxBridges)
	}

	b := &Bridges{}
	var transports []string
	for _, r := range raw {
		line, tr, err := ParseBridgeLine(r)
		if err != nil {
			return nil, fmt.Errorf("bridge %q: %w", shorten(r), err)
		}
		b.Lines = append(b.Lines, line)
		if tr != "" && !slices.Contains(transports, tr) {
			transports = append(transports, tr)
		}
	}
	if len(transports) == 0 {
		return b, nil // plain bridges need no transport program
	}

	if o.PTPath != "" {
		exe, err := filepath.Abs(o.PTPath)
		if err != nil {
			return nil, err
		}
		if err := checkTrusted(exe); err != nil {
			return nil, fmt.Errorf("--pt-path %s: %w", o.PTPath, err)
		}
		arg, err := ptArgPath(torDir, exe)
		if err != nil {
			return nil, err
		}
		b.Plugins = []string{strings.Join(transports, ",") + " exec " + arg}
		return b, nil
	}

	// One plugin entry per program, listing the transports it runs.
	type plugin struct {
		types []string
		cmd   string
	}
	var plugins []*plugin
	add := func(tr, cmd string) {
		for _, p := range plugins {
			if p.cmd == cmd {
				p.types = append(p.types, tr)
				return
			}
		}
		plugins = append(plugins, &plugin{types: []string{tr}, cmd: cmd})
	}
	for _, tr := range transports {
		cmd, err := pluginFor(tr, torDir, ptDir, cfg)
		if err != nil {
			return nil, err
		}
		add(tr, cmd)
	}
	for _, p := range plugins {
		b.Plugins = append(b.Plugins, strings.Join(p.types, ",")+" exec "+p.cmd)
	}
	return b, nil
}

// pluginFor returns "program [args]" for a transport.
func pluginFor(tr, torDir, ptDir string, cfg *ptConfig) (string, error) {
	if cfg != nil {
		for _, line := range cfg.PluggableTransports {
			f := strings.Fields(line)
			if len(f) < 4 || f[0] != "ClientTransportPlugin" || f[2] != "exec" {
				continue
			}
			if !slices.Contains(strings.Split(f[1], ","), tr) {
				continue
			}
			rel, err := filepath.Rel(torDir, ptDir)
			if err != nil {
				return "", err
			}
			exe := strings.ReplaceAll(f[3], "${pt_path}", rel+string(filepath.Separator))
			if !filepath.IsAbs(exe) {
				exe = filepath.Join(torDir, exe)
			}
			if err := checkTrusted(exe); err != nil {
				return "", fmt.Errorf("transport program %s: %w", exe, err)
			}
			arg, err := ptArgPath(torDir, exe)
			if err != nil {
				return "", err
			}
			for _, a := range f[4:] {
				for i := 0; i < len(a); i++ {
					if a[i] < 0x21 || a[i] > 0x7e {
						return "", errors.New("pt_config.json has an invalid transport argument")
					}
				}
			}
			return strings.Join(append([]string{arg}, f[4:]...), " "), nil
		}
	}
	names, ok := ptPrograms[tr]
	if !ok {
		return "", fmt.Errorf("no known program runs the %q transport; give one with --pt-path", tr)
	}
	for _, name := range names {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		var exe string
		if ptDir != "" {
			if p := filepath.Join(ptDir, name); fileExists(p) {
				exe = p
			}
		}
		if exe == "" {
			if p, err := exec.LookPath(name); err == nil && filepath.IsAbs(p) {
				exe = p
			}
		}
		if exe == "" {
			continue
		}
		if err := checkTrusted(exe); err != nil {
			return "", fmt.Errorf("transport program %s: %w", exe, err)
		}
		return ptArgPath(torDir, exe)
	}
	return "", fmt.Errorf("no program for the %s transport was found next to %s or on PATH (it ships with Tor Browser and the Tor Expert Bundle as lyrebird); give one with --pt-path",
		tr, filepath.Join(torDir, "tor"))
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// ptArgPath turns the program path into a form Tor's configuration can
// hold. Tor splits ClientTransportPlugin at spaces, so a path with spaces
// is given relative to tor's folder (Tor runs with that as its working
// directory) or, on Windows, in its short 8.3 form.
func ptArgPath(torDir, exe string) (string, error) {
	if rel, err := filepath.Rel(torDir, exe); err == nil && filepath.IsLocal(rel) && !hasSpace(rel) {
		return rel, nil
	}
	if !hasSpace(exe) {
		return exe, nil
	}
	if short, ok := shortPath(exe); ok && !hasSpace(short) {
		return short, nil
	}
	return "", fmt.Errorf("Tor cannot run %s because its path contains spaces; move it, or put it inside %s", exe, torDir)
}

func hasSpace(s string) bool { return strings.ContainsAny(s, " \t") }

func shorten(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// torrcBridges renders the bridge part of Tor's configuration.
func (b *Bridges) torrc() string {
	if b == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("UseBridges 1\n")
	for _, l := range b.Lines {
		sb.WriteString("Bridge " + l + "\n")
	}
	for _, p := range b.Plugins {
		sb.WriteString("ClientTransportPlugin " + p + "\n")
	}
	return sb.String()
}
