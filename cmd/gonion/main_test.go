package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseArgsInterleaved(t *testing.T) {
	var o options
	fs := newFlagSet(&o, io.Discard)
	pos, err := parseArgs(fs, []string{"-n", "4", "http://x.onion/a", "-q", "--", "-weird"})
	if err != nil {
		t.Fatal(err)
	}
	if o.circuits != 4 || !o.quiet || len(pos) != 2 || pos[0] != "http://x.onion/a" || pos[1] != "-weird" {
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
		{"download", "-n", "0", "http://x.onion/f"},
		{"download", "--socks", "8.8.8.8:9050", "http://x.onion/f"},
		{"download", "--sha256", "abc", "http://x.onion/f"},
		{"download", "-q", "-v", "http://x.onion/f"},
		{"download", "-H", "Range: bytes=0-1", "http://x.onion/f"},
		{"download", "http://x.onion/a", "http://x.onion/b"},
		{"bogus"},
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
	if _, err := parseArgs(fs, []string{"--config", cfg, "-r", "2", "http://x.onion/f"}); err != nil {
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
