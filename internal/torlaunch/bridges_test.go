package torlaunch

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const fp = "0123456789ABCDEF0123456789ABCDEF01234567"

func TestParseBridgeLine(t *testing.T) {
	good := map[string]string{
		"obfs4 192.0.2.1:443 " + fp + " cert=abc iat-mode=0":             "obfs4",
		"Bridge  obfs4 192.0.2.1:443 " + fp + "  cert=abc":               "obfs4",
		"192.0.2.7:9001 " + fp:                                           "",
		"snowflake 192.0.2.3:80 " + fp + " url=https://x.example/ f=1":   "snowflake",
		"webtunnel [2001:db8::1]:443 " + fp + " url=https://x.example/p": "webtunnel",
	}
	for in, tr := range good {
		line, got, err := ParseBridgeLine(in)
		if err != nil || got != tr || strings.Contains(line, "  ") || strings.HasPrefix(line, "Bridge") {
			t.Errorf("%q: line %q transport %q err %v", in, line, got, err)
		}
	}
	for _, bad := range []string{
		"", "Bridge", "obfs4", "obfs4 example.com:443 " + fp, // hostnames would need DNS
		"obfs4 192.0.2.1:0", "obfs-4 192.0.2.1:443", "obfs4 192.0.2.1:443 junk",
		"obfs4 192.0.2.1:443\nUseBridges 0", "obfs4 192.0.2.1:443 cert=\x00", "obfs4 192.0.2.1:443 ü=1",
		strings.Repeat("a", 5000),
	} {
		if _, _, err := ParseBridgeLine(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func exeFile(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func exe(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// A Tor Browser style layout: tor, and next to it a transport folder with
// lyrebird and pt_config.json, in a path with spaces.
func browserLayout(t *testing.T) Candidate {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "Tor Browser", "tor")
	exeFile(t, filepath.Join(dir, "tor"))
	pt := filepath.Join(dir, "pluggable_transports")
	exeFile(t, filepath.Join(pt, "lyrebird"))
	exeFile(t, filepath.Join(pt, "conjure-client"))
	cfg := `{
  "pluggableTransports": {
    "lyrebird": "ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec ${pt_path}` + exe("lyrebird") + `",
    "snowflake": "ClientTransportPlugin snowflake exec ${pt_path}` + exe("lyrebird") + `",
    "conjure": "ClientTransportPlugin conjure exec ${pt_path}` + exe("conjure-client") + ` -registerURL https://registration.example/api"
  },
  "bridges": {
    "meek-azure": ["meek_lite 192.0.2.20:80 url=https://cdn.example front=www.example.com"],
    "obfs4": ["obfs4 192.0.2.30:443 ` + fp + ` cert=AAAA iat-mode=0", "obfs4 192.0.2.31:443 ` + fp + ` cert=BBBB iat-mode=0"],
    "snowflake": ["snowflake 192.0.2.3:80 ` + fp + ` url=https://broker.example/"]
  }
}`
	if err := os.WriteFile(filepath.Join(pt, "pt_config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return Candidate{Path: filepath.Join(dir, exe("tor"))}
}

func TestPrepareBridgesFromTorBrowserLayout(t *testing.T) {
	tor := browserLayout(t)
	rel := filepath.Join("pluggable_transports", exe("lyrebird"))

	b, err := PrepareBridges(tor, BridgeOptions{Builtin: "obfs4"})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Lines) != 2 || len(b.Plugins) != 1 || b.Plugins[0] != "obfs4 exec "+rel {
		t.Fatalf("obfs4: %+v", b)
	}

	// Mixed user lines: one program serves both transports; "meek" finds
	// the "meek-azure" set; conjure keeps its arguments.
	b, err = PrepareBridges(tor, BridgeOptions{
		Lines:   []string{"snowflake 192.0.2.4:80 " + fp + " url=https://b.example/", "conjure 192.0.2.5:80 " + fp},
		Builtin: "meek",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"snowflake,meek_lite exec " + rel,
		"conjure exec " + filepath.Join("pluggable_transports", exe("conjure-client")) + " -registerURL https://registration.example/api",
	}
	if strings.Join(b.Plugins, "|") != strings.Join(want, "|") || len(b.Lines) != 3 {
		t.Fatalf("mixed: %+v", b)
	}
	conf := b.torrc()
	if !strings.HasPrefix(conf, "UseBridges 1\nBridge snowflake 192.0.2.4:80") || !strings.Contains(conf, "\nClientTransportPlugin conjure exec ") {
		t.Fatalf("torrc:\n%s", conf)
	}

	// Plain bridges need no program.
	if b, err := PrepareBridges(tor, BridgeOptions{Lines: []string{"192.0.2.9:9001"}}); err != nil || len(b.Plugins) != 0 {
		t.Fatalf("plain bridge: %+v %v", b, err)
	}
	if _, err := PrepareBridges(tor, BridgeOptions{Builtin: "nope"}); err == nil || !strings.Contains(err.Error(), "obfs4") {
		t.Fatalf("unknown set: %v", err)
	}
	if _, err := PrepareBridges(tor, BridgeOptions{Lines: []string{"fancy 192.0.2.4:80"}}); err == nil {
		t.Fatal("transport with no program accepted")
	}
}

func TestPrepareBridgesWithoutPTConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tor")
	exeFile(t, filepath.Join(dir, "tor"))
	tor := Candidate{Path: filepath.Join(dir, exe("tor"))}
	t.Setenv("PATH", "")

	if _, err := PrepareBridges(tor, BridgeOptions{Builtin: "obfs4"}); err == nil || !strings.Contains(err.Error(), "bridges.torproject.org") {
		t.Fatalf("builtin without pt_config.json: %v", err)
	}
	line := "obfs4 192.0.2.1:443 " + fp + " cert=abc iat-mode=0"
	if _, err := PrepareBridges(tor, BridgeOptions{Lines: []string{line}}); err == nil || !strings.Contains(err.Error(), "--pt-path") {
		t.Fatalf("missing program: %v", err)
	}
	// The older folder name, with the program found by name.
	exeFile(t, filepath.Join(dir, "PluggableTransports", "obfs4proxy"))
	b, err := PrepareBridges(tor, BridgeOptions{Lines: []string{line}})
	if err != nil || b.Plugins[0] != "obfs4 exec "+filepath.Join("PluggableTransports", exe("obfs4proxy")) {
		t.Fatalf("by name: %+v %v", b, err)
	}
	// --pt-path elsewhere, without spaces: used as an absolute path.
	other := filepath.Join(t.TempDir(), "lyrebird")
	if hasSpace(other) {
		return // the temporary folder itself has spaces on this system
	}
	exeFile(t, other)
	b, err = PrepareBridges(tor, BridgeOptions{Lines: []string{line}, PTPath: exe(other)})
	if err != nil || !strings.HasSuffix(b.Plugins[0], " exec "+exe(other)) {
		t.Fatalf("--pt-path: %+v %v", b, err)
	}
}

// Start writes the bridges into its own torrc, and drops them again on
// the next start without bridges.
func TestStartWritesBridges(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tor")
	b := &Bridges{Lines: []string{"192.0.2.9:9001"}}
	for _, br := range []*Bridges{b, nil} {
		inst, err := Start(context.Background(), Options{Tor: fakeCandidate(t), DataDir: dir, Timeout: 30 * time.Second, Bridges: br})
		if err != nil {
			t.Fatal(err)
		}
		inst.Close()
		conf, err := os.ReadFile(filepath.Join(dir, "gonion-torrc"))
		if err != nil {
			t.Fatal(err)
		}
		if has := strings.Contains(string(conf), "Bridge 192.0.2.9:9001"); has != (br != nil) {
			t.Fatalf("bridges %v, torrc:\n%s", br != nil, conf)
		}
	}
}

// An older Tor Browser layout has lyrebird but no pt_config.json: the
// built-in list comes from another install, the program from this one.
func TestBuiltinBridgesFromAnotherInstall(t *testing.T) {
	withList := browserLayout(t)
	dir := filepath.Join(t.TempDir(), "Browser", "TorBrowser", "Tor")
	exeFile(t, filepath.Join(dir, "tor"))
	exeFile(t, filepath.Join(dir, "PluggableTransports", "lyrebird"))
	newer := Candidate{Path: filepath.Join(dir, exe("tor"))}

	if _, err := BuiltinBridges([]Candidate{newer}, "obfs4"); err == nil {
		t.Fatal("found a list where there is none")
	}
	set, err := BuiltinBridges([]Candidate{newer, withList}, "obfs4")
	if err != nil || len(set) != 2 {
		t.Fatalf("%v %v", set, err)
	}
	b, err := PrepareBridges(newer, BridgeOptions{Lines: set})
	if err != nil || b.Plugins[0] != "obfs4 exec "+filepath.Join("PluggableTransports", exe("lyrebird")) {
		t.Fatalf("%+v %v", b, err)
	}
	if _, err := BuiltinBridges([]Candidate{withList}, "nope"); err == nil || !strings.Contains(err.Error(), "snowflake") {
		t.Fatalf("unknown set: %v", err)
	}
}

func TestReadBridgesFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bridges.txt")
	os.WriteFile(p, []byte("# mine\n\nobfs4 192.0.2.1:443 "+fp+" cert=a\r\n192.0.2.2:9001\n"), 0o600)
	lines, err := ReadBridgesFile(p)
	if err != nil || len(lines) != 2 {
		t.Fatalf("%v %v", lines, err)
	}
	os.WriteFile(p, []byte("# nothing\n"), 0o600)
	if _, err := ReadBridgesFile(p); err == nil {
		t.Fatal("empty file accepted")
	}
}
