package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	hashA = strings.Repeat("a", 64)
	hashB = strings.Repeat("b", 64)
)

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseListLine(t *testing.T) {
	e, err := parseListLine(3, onionURL+`  sha256=`+strings.ToUpper(hashA)+`	name="My file v2.zip"`)
	if err != nil {
		t.Fatal(err)
	}
	if e.url != onionURL || e.name != "My file v2.zip" || e.sha256 != hashA || e.line != 3 {
		t.Fatalf("%+v", e)
	}
	if e, err := parseListLine(1, onionURL); err != nil || e.name != "" || e.sha256 != "" {
		t.Fatalf("plain URL: %+v %v", e, err)
	}
	for _, bad := range []string{
		onionURL + " name=../evil.exe",
		onionURL + ` name=dir\evil.exe`,
		onionURL + " name=..",
		onionURL + " name=",
		onionURL + " name=a name=b",
		onionURL + " sha256=abc",
		onionURL + " sha256=" + hashA + " sha256=" + hashB,
		onionURL + " size=10",
		onionURL + " extra",
		onionURL + ` name="unterminated`,
		`"` + onionURL + `"`,
	} {
		if _, err := parseListLine(1, bad); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
}

func TestReadSumsFile(t *testing.T) {
	p := writeFile(t, "SHA256SUMS", "# release\n"+
		hashA+"  tool.zip\n"+
		strings.ToUpper(hashB)+" *dist/other.bin\n"+
		"SHA256 (bsd.tar.gz) = "+hashA+"\n"+
		hashA+"  twice.bin\n"+hashB+"  sub/twice.bin\n")
	s, err := readSumsFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.hash["tool.zip"] != hashA || s.hash["other.bin"] != hashB || s.hash["bsd.tar.gz"] != hashA {
		t.Fatalf("%+v", s.hash)
	}
	if !s.ambiguous["twice.bin"] || s.hash["twice.bin"] != "" {
		t.Fatal("same name with two hashes not marked ambiguous")
	}
	for _, bad := range []string{"not a checksum\n", hashA[:63] + "  x\n", hashA + "  \n", "# nothing\n"} {
		if _, err := readSumsFile(writeFile(t, "bad", bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func listOptions(t *testing.T, list string) *options {
	return &options{inputList: writeFile(t, "urls.txt", list), outputDir: t.TempDir()}
}

func TestBuildJobs(t *testing.T) {
	o := listOptions(t, "")
	sumsFile := &sums{path: "SUMS", hash: map[string]string{"f": hashB, "listed.bin": hashB}, ambiguous: map[string]bool{}}
	var notes []string
	note := func(f string, a ...any) { notes = append(notes, f) }
	entries := []listEntry{
		{line: 1, url: onionURL}, // saved as "f", hash from the file
		{line: 2, url: onionURL + "?v=2", name: "listed.bin", sha256: hashA}, // line hash wins
		{line: 3, url: "https://example.com/plain.iso"},                      // no hash anywhere
		{line: 4, url: onionURL + "x", name: "a:b.txt"},                      // name gets cleaned
	}
	jobs, err := buildJobs(o, entries, sumsFile, note)
	if err != nil {
		t.Fatal(err)
	}
	if jobs[0].sha256 != hashB || filepath.Base(jobs[0].out) != "f" {
		t.Fatalf("job 0: %+v", jobs[0])
	}
	if jobs[1].sha256 != hashA || filepath.Base(jobs[1].out) != "listed.bin" {
		t.Fatalf("job 1: %+v", jobs[1])
	}
	if jobs[2].sha256 != "" || filepath.Base(jobs[3].out) != "a_b.txt" || filepath.Dir(jobs[3].out) != o.outputDir {
		t.Fatalf("jobs 2-3: %+v %+v", jobs[2], jobs[3])
	}
	if len(notes) != 4 { // differing hash, two not listed, cleaned name
		t.Fatalf("notes: %q", notes)
	}

	// Two lines saving to the same file.
	if _, err := buildJobs(o, []listEntry{{line: 1, url: onionURL}, {line: 2, url: onionURL + "?again"}}, nil, note); err == nil ||
		!strings.Contains(err.Error(), "line 1") {
		t.Fatalf("duplicate output: %v", err)
	}
	if _, err := buildJobs(o, []listEntry{{line: 1, url: onionURL, name: "x.bin"}, {line: 2, url: onionURL + "x", name: "X.BIN"}}, nil, note); err == nil &&
		(filepath.Separator == '\\') {
		t.Fatal("names differing only in case accepted on Windows")
	}

	// A hash makes plain http:// to a normal website acceptable.
	plain := "http://example.com/file.tar.gz"
	if _, err := buildJobs(o, []listEntry{{line: 1, url: plain}}, nil, note); err == nil {
		t.Fatal("plain http without a hash accepted")
	}
	if _, err := buildJobs(o, []listEntry{{line: 1, url: plain, sha256: hashA}}, nil, note); err != nil {
		t.Fatalf("plain http with a hash on the line: %v", err)
	}
	withSums := &sums{path: "SUMS", hash: map[string]string{"file.tar.gz": hashA}, ambiguous: map[string]bool{}}
	if _, err := buildJobs(o, []listEntry{{line: 1, url: plain}}, withSums, note); err != nil {
		t.Fatalf("plain http with a hash from the file: %v", err)
	}
	amb := &sums{path: "SUMS", hash: map[string]string{}, ambiguous: map[string]bool{"f": true}}
	if _, err := buildJobs(o, []listEntry{{line: 1, url: onionURL}}, amb, note); err == nil {
		t.Fatal("ambiguous checksum accepted")
	}
}

// Errors in a list stop everything before Tor is even looked for.
func TestListErrorsAreUsageErrors(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	cases := []struct{ list, want string }{
		{onionURL + " name=../x\n", "line 1"},
		{"# c\n\n" + onionURL + "\n" + onionURL + "?b\n", "line 4"},
		{onionURL + " sha256=nope\n", "line 1"},
	}
	for _, tc := range cases {
		var out, errb bytes.Buffer
		code := run([]string{"download", "--input-list", writeFile(t, "l.txt", tc.list)}, &out, &errb)
		if code != exitUsage || !strings.Contains(errb.String(), tc.want) {
			t.Errorf("%q: exit %d, %q", tc.list, code, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"download", "--sha256", hashA, "--sha256-file", "x", onionURL}, &out, &errb); code != exitUsage {
		t.Errorf("--sha256 with --sha256-file: exit %d", code)
	}
}
