package fsutil

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeFilename(t *testing.T) {
	cases := map[string]string{
		"file.zip":           "file.zip",
		"../../etc/passwd":   "_.._etc_passwd",
		`..\..\win.ini`:      `_.._win.ini`,
		"C:evil.exe":         "C_evil.exe",
		"a\x00b\nc":          "a_b_c",
		"evil‮gpj.exe":       "evil_gpj.exe",
		"zero​width":         "zero_width",
		"...hidden":          "hidden",
		"trailing. . ":       "trailing",
		"-rf":                "_rf",
		"CON":                "_CON",
		"nul.txt":            "_nul.txt",
		"COM1.tar.gz":        "_COM1.tar.gz",
		"lpt9":               "_lpt9",
		"COM10":              "COM10",
		"console.log":        "console.log",
		"":                   "download.bin",
		"...":                "download.bin",
		"\xff\xfe":           "__",
		"ok name (1).tar.gz": "ok name (1).tar.gz",
		"日本語.txt":            "日本語.txt",
	}
	for in, want := range cases {
		if got := SanitizeFilename(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	long := strings.Repeat("é", 300)
	got := SanitizeFilename(long)
	if len(got) > maxNameBytes || !utf8.ValidString(got) {
		t.Fatalf("long name not cut safely: %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
}

func TestNameFromURL(t *testing.T) {
	cases := map[string]string{
		"http://x.onion/a/b/file.zip?q=1#f": "file.zip",
		"http://x.onion/":                   "download.bin",
		"http://x.onion":                    "download.bin",
		"http://x.onion/dir/":               "dir",
		"http://x.onion/%2e%2e%2fpasswd":    "_passwd",
		"http://x.onion/a%5c..%5cb.exe":     "a_.._b.exe",
		"http://x.onion/my%20file.txt":      "my file.txt",
	}
	for in, want := range cases {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := NameFromURL(u); got != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
}

func FuzzSanitizeFilename(f *testing.F) {
	f.Add("../a")
	f.Add("CON.txt")
	f.Fuzz(func(t *testing.T, s string) {
		out := SanitizeFilename(s)
		if out == "" || len(out) > maxNameBytes+1 || !utf8.ValidString(out) ||
			strings.ContainsAny(out, `/\:*?"<>|`) || out == "." || out == ".." ||
			strings.HasPrefix(out, ".") || strings.HasPrefix(out, "-") {
			t.Fatalf("unsafe output %q from %q", out, s)
		}
		if filepath.Base(out) != out {
			t.Fatalf("not a single component: %q", out)
		}
	})
}

func TestWriteFileAtomicAndSymlinkRefusal(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	if err := WriteFileAtomic(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Fatalf("got %q", b)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}

	if _, err := RegularOrMissing(dir); err == nil {
		t.Fatal("directory accepted as regular file")
	}
	victim := filepath.Join(dir, "victim")
	link := filepath.Join(dir, "link")
	_ = os.WriteFile(victim, []byte("keep"), 0o600)
	if err := os.Symlink(victim, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need developer mode on Windows")
		}
		t.Fatal(err)
	}
	if err := WriteFileAtomic(link, []byte("pwned")); err == nil {
		t.Fatal("wrote through a symlink")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatal("symlink target modified")
	}
}
