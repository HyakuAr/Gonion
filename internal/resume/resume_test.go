package resume

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gonion/internal/plan"
)

func sample(t *testing.T) *Manifest {
	t.Helper()
	chunks, err := plan.BySize(10, 4)
	if err != nil {
		t.Fatal(err)
	}
	return New(Fingerprint("url", "http://x.onion/f"), Fingerprint("etag", ""), 10, chunks)
}

func TestRoundTripAndNoPlaintextURL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.gonion-resume")
	m := sample(t)
	m.Chunks[1].Done = true
	m.Chunks[1].SHA256 = strings.Repeat("ab", 32)
	if err := m.Save(p); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, []byte("x.onion")) {
		t.Fatal("URL stored in plaintext")
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Matches(m.Source, m.Validator, 10) || got.DoneBytes() != 4 || len(got.Plan()) != 3 {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestLoadMissing(t *testing.T) {
	m, err := Load(filepath.Join(t.TempDir(), "nope"))
	if m != nil || err != nil {
		t.Fatalf("got %v %v", m, err)
	}
}

func TestLoadRejectsTampering(t *testing.T) {
	dir := t.TempDir()
	good := `{"version":1,"source":"` + strings.Repeat("a", 64) + `","validator":"` + strings.Repeat("b", 64) +
		`","size":10,"chunks":[{"start":0,"end":9,"done":false}]}`
	if err := os.WriteFile(filepath.Join(dir, "ok"), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(dir, "ok")); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	bad := map[string]string{
		"gap":          strings.Replace(good, `"start":0`, `"start":1`, 1),
		"overrun":      strings.Replace(good, `"end":9`, `"end":10`, 1),
		"short":        strings.Replace(good, `"end":9`, `"end":8`, 1),
		"done no hash": strings.Replace(good, `"done":false`, `"done":true`, 1),
		"bad hash":     strings.Replace(good, `"done":false`, `"done":true,"sha256":"zz"`, 1),
		"unknown key":  strings.Replace(good, `"size":10`, `"size":10,"url":"x"`, 1),
		"version":      strings.Replace(good, `"version":1`, `"version":2`, 1),
		"neg size":     strings.Replace(good, `"size":10`, `"size":-1`, 1),
		"trailing":     good + `{}`,
		"not json":     "garbage",
		"bad source":   strings.Replace(good, strings.Repeat("a", 64), "A", 1),
	}
	for name, body := range bad {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_"))
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHashRange(t *testing.T) {
	r := bytes.NewReader([]byte("hello world"))
	h, err := HashRange(r, 6, 10)
	if err != nil || h != "486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7" {
		t.Fatalf("got %s %v", h, err)
	}
	if _, err := HashRange(r, 6, 20); err == nil {
		t.Fatal("range past EOF accepted")
	}
}
