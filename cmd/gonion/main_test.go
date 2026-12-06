package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gonion/internal/testsocks"
	"gonion/internal/torclient"
)

const onionURL = "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/f"

func TestParseArgsInterleaved(t *testing.T) {
	var o options
	fs := newFlagSet(&o, io.Discard)
	pos, err := parseArgs(fs, []string{"-n", "4", onionURL, "-q", "--", "-weird"})
	if err != nil {
		t.Fatal(err)
	}
	if o.circuits != 4 || !o.quiet || len(pos) != 2 || pos[0] != onionURL || pos[1] != "-weird" {
		t.Fatalf("got %+v %v", o, pos)
	}
}

func TestParseURL(t *testing.T) {
	for _, ok := range []string{"http://x.onion/f", "https://example.com/a?b=c#frag"} {
		u, err := parseURL(ok)
		if err != nil || u.Fragment != "" {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"ftp://x/f", "file:///etc/passwd", "http:///nohost", "http://user:pw@x.onion/",
		"x.onion/f", "javascript:alert(1)", "http://x.onion/\x00", strings.Repeat("a", 9000)} {
		if _, err := parseURL(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	cases := [][]string{
		{"download"},
		{"download", "-n", "0", onionURL},
		{"download", "--socks", "8.8.8.8:9050", onionURL},
		{"download", "--sha256", "abc", onionURL},
		{"download", "-q", "-v", onionURL},
		{"download", "-H", "Range: bytes=0-1", onionURL},
		{"download", onionURL, onionURL},
		{"bogus"},
		// privacy policy
		{"download", "http://x.onion/f"},                             // invalid onion address
		{"download", "http://example.com/f"},                         // plain http to clearnet
		{"download", "--onion-only", "https://example.com/f"},        // clearnet with --onion-only
		{"download", "--onion-only", "--verify-isolation", onionURL}, // contradictory
		{"download", "--sha256", strings.Repeat("a", 64), "--input-list", "x.txt"},
		{"download", "--tor-path", "tor", "--no-tor-autostart", onionURL},
		{"download", "--tor-path", "tor", "--socks", "127.0.0.1:9050", onionURL},
		// stealth and bridges
		{"download", "--stealth", "-n", "8", onionURL},
		{"download", "--bridge", "192.0.2.1:9001", "--socks", "127.0.0.1:9050", onionURL},
		{"download", "--builtin-bridges", "obfs4", "--no-tor-autostart", onionURL},
		{"download", "--pt-path", "lyrebird", onionURL},
		{"download", "--builtin-bridges", "../x", onionURL},
		{"download", "--bridge", "obfs4 example.com:443", onionURL},
		{"download", "--bridges-file", "does-not-exist.txt", onionURL},
	}
	for _, args := range cases {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != exitUsage {
			t.Errorf("%v: exit %d, stderr %q", args, code, errb.String())
		}
	}
}

func TestConfigAppliedButFlagsWin(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "g.conf")
	os.WriteFile(cfg, []byte("circuits = 3\nretries = 9\n"), 0o600)
	var o options
	fs := newFlagSet(&o, io.Discard)
	if _, err := parseArgs(fs, []string{"--config", cfg, "-r", "2", onionURL}); err != nil {
		t.Fatal(err)
	}
	if err := applyConfig(fs, &o); err != nil {
		t.Fatal(err)
	}
	if o.circuits != 3 || o.retries != 2 {
		t.Fatalf("circuits=%d retries=%d", o.circuits, o.retries)
	}
	os.WriteFile(cfg, []byte("header = X: y\n"), 0o600)
	if err := applyConfig(newFlagSet(&options{configPath: cfg}, io.Discard), &options{configPath: cfg}); err == nil {
		t.Fatal("non-whitelisted config key accepted")
	}
}

// Policy checks that pass must reach the Tor check, which then decides.
func TestPolicyAllowsAndTorCheckGates(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	proxy, err := testsocks.Start("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	proxy.NotTor.Store(true)
	allowed := [][]string{
		{"download", "--socks", proxy.Addr(), "https://example.com/f"},
		{"download", "--socks", proxy.Addr(), "--allow-insecure-http", "http://example.com/f"},
		{"download", "--socks", proxy.Addr(), "--sha256", strings.Repeat("a", 64), "http://example.com/f"},
		{"download", "--socks", proxy.Addr(), "--onion-only", onionURL},
	}
	for _, args := range allowed {
		var out, errb bytes.Buffer
		code := run(args, &out, &errb)
		if code != exitFail || !strings.Contains(errb.String(), "does not identify as Tor") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errb.String())
		}
	}
}

func TestHelpMentionsEveryFlag(t *testing.T) {
	var o options
	fs := newFlagSet(&o, io.Discard)
	fs.VisitAll(func(f *flag.Flag) {
		prefix := "--"
		if len(f.Name) == 1 {
			prefix = "-"
		}
		if !strings.Contains(usageText, prefix+f.Name) {
			t.Errorf("help does not mention %s%s", prefix, f.Name)
		}
	})
	for _, line := range strings.Split(usageText, "\n") {
		if len(line) > 80 {
			t.Errorf("help line over 80 columns: %q", line)
		}
	}
}

func TestNoTorAutostartReportsMissingTor(t *testing.T) {
	for _, addr := range wellKnownSocks {
		if torclient.CheckIsTor(context.Background(), addr) == nil {
			t.Skipf("a real Tor is running on %s", addr)
		}
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	var out, errb bytes.Buffer
	code := run([]string{"download", "--no-tor-autostart", onionURL}, &out, &errb)
	if code != exitFail || !strings.Contains(errb.String(), "no Tor is running") {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}

func TestConfigTorLastUsedIsAHintNotAFlag(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "g.conf")
	os.WriteFile(cfg, []byte("tor-last-used = \"/opt/tor/bin/tor\"\ntor-found = \"/srv/tor/tor\"\nsocks = 127.0.0.1:9150\n"), 0o600)
	var o options
	fs := newFlagSet(&o, io.Discard)
	if _, err := parseArgs(fs, []string{"--config", cfg, onionURL}); err != nil {
		t.Fatal(err)
	}
	if err := applyConfig(fs, &o); err != nil {
		t.Fatal(err)
	}
	if o.torLastUsed != "/opt/tor/bin/tor" || o.torFound != "/srv/tor/tor" || o.torPath != "" || !o.socksExplicit || o.configFile != cfg {
		t.Fatalf("%+v", o)
	}
}

func TestFindTorTakesNoOtherArguments(t *testing.T) {
	for _, extra := range [][]string{{"-v"}, {"--config", "x.conf"}, {onionURL}} {
		var out, errb bytes.Buffer
		code := run(append([]string{"--find-tor"}, extra...), &out, &errb)
		if code != exitUsage || !strings.Contains(errb.String(), "takes no other arguments") {
			t.Errorf("%v: exit %d, stderr %q", extra, code, errb.String())
		}
	}
	// It is not a download option either.
	var out, errb bytes.Buffer
	if code := run([]string{"download", "--find-tor", onionURL}, &out, &errb); code != exitUsage {
		t.Errorf("download --find-tor: exit %d", code)
	}
}

func TestStealthCircuits(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "g.conf")
	os.WriteFile(cfg, []byte("circuits = 8\nstealth = true\n"), 0o600)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"--config", cfg, onionURL}, stealthCircuits},
		{[]string{"--config", cfg, "-n", "3", onionURL}, 3},
	} {
		var o options
		fs := newFlagSet(&o, io.Discard)
		if _, err := parseArgs(fs, tc.args); err != nil {
			t.Fatal(err)
		}
		if err := applyConfig(fs, &o); err != nil {
			t.Fatal(err)
		}
		o.applyStealth()
		if !o.stealth || o.circuits != tc.want {
			t.Fatalf("%v: stealth=%v circuits=%d", tc.args, o.stealth, o.circuits)
		}
	}
}
