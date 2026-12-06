package config

import (
	"strings"
	"testing"
)

var allowed = map[string]bool{"socks": true, "circuits": true, "user-agent": true}

func TestParse(t *testing.T) {
	in := `
# defaults
socks = 127.0.0.1:9150   # Tor Browser port
circuits=16
user_agent = "Mozilla/5.0 (X; rv:1) # not a comment"
`
	got, err := Parse(strings.NewReader(in), allowed)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"socks": "127.0.0.1:9150", "circuits": "16", "user-agent": "Mozilla/5.0 (X; rv:1) # not a comment"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestParseRejects(t *testing.T) {
	bad := map[string]string{
		"unknown key":  "proxy = x",
		"duplicate":    "socks = a\nsocks = b",
		"no equals":    "socks",
		"empty value":  "socks =",
		"unterminated": `user-agent = "abc`,
		"trailing":     `user-agent = "abc" def`,
		"control char": "socks = a\x01b",
		"long line":    "socks = " + strings.Repeat("a", 5000),
		"too big":      strings.Repeat("# filler line\n", 6000),
	}
	for name, in := range bad {
		if _, err := Parse(strings.NewReader(in), allowed); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("socks = 127.0.0.1:9050\n")
	f.Add(`user-agent = "x"`)
	f.Fuzz(func(t *testing.T, s string) {
		m, err := Parse(strings.NewReader(s), allowed)
		if err != nil {
			return
		}
		for k, v := range m {
			if !allowed[k] || strings.ContainsAny(v, "\r\n\x00") {
				t.Fatalf("bad entry %q=%q", k, v)
			}
		}
	})
}
