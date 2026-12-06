package torlaunch

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gonion/internal/testsocks"
	"gonion/internal/torclient"
)

// The test binary doubles as a fake tor when GONION_FAKE_TOR is set.
func TestMain(m *testing.M) {
	if os.Getenv("GONION_FAKE_TOR") == "1" {
		fakeTor()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fakeTor() {
	args := map[string]string{}
	for i := 1; i < len(os.Args); i++ {
		if os.Args[i] == "--version" {
			fmt.Println("Tor version 0.4.9.99 (git-fake).")
			return
		}
		if i+1 < len(os.Args) {
			args[os.Args[i]] = os.Args[i+1]
			i++
		}
	}
	mode := os.Getenv("GONION_FAKE_TOR_MODE")
	if mode == "die" {
		fmt.Println("[err] It looks like another Tor process is running with the same data directory.")
		os.Exit(1)
	}
	proxy, err := testsocks.Start("127.0.0.1:1")
	if err != nil {
		os.Exit(2)
	}
	cookie := make([]byte, 32)
	rand.Read(cookie)
	os.WriteFile(args["--CookieAuthFile"], cookie, 0o600)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	os.WriteFile(args["--ControlPortWriteToFile"], []byte("PORT="+ln.Addr().String()+"\n"), 0o600)
	conn, err := ln.Accept()
	if err != nil {
		os.Exit(3)
	}
	r := bufio.NewReader(conn)
	progress := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return // controller hung up: an owned Tor exits
		}
		cmd := strings.TrimSpace(line)
		reply := "250 OK"
		switch {
		case strings.HasPrefix(cmd, "AUTHENTICATE "):
			if strings.TrimPrefix(cmd, "AUTHENTICATE ") != hex.EncodeToString(cookie) {
				reply = "515 Authentication failed"
			}
		case cmd == "GETINFO net/listeners/socks":
			reply = `250-net/listeners/socks="` + proxy.Addr() + "\"\r\n250 OK"
		case cmd == "GETINFO status/bootstrap-phase":
			reply = fmt.Sprintf("250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=%d TAG=x SUMMARY=\"Step %d\"\r\n250 OK", progress, progress)
			if mode != "stuck" {
				progress = min(progress+50, 100)
			}
		case cmd == "GETINFO status/version/current":
			reply = "250-status/version/current=recommended\r\n250 OK"
		case cmd == "SIGNAL HALT":
			conn.Write([]byte("250 OK\r\n"))
			return
		}
		conn.Write([]byte(reply + "\r\n"))
	}
}

func fakeCandidate(t *testing.T) Candidate {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GONION_FAKE_TOR", "1")
	return Candidate{Path: exe}
}

func TestStartAndCloseWithFakeTor(t *testing.T) {
	var seen []int
	inst, err := Start(context.Background(), Options{
		Tor: fakeCandidate(t), DataDir: filepath.Join(t.TempDir(), "tor"), Timeout: 30 * time.Second,
		Progress: func(p int, _ string) { seen = append(seen, p) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 || seen[2] != 100 || inst.VersionStatus != "recommended" {
		t.Fatalf("progress %v status %q", seen, inst.VersionStatus)
	}
	if err := torclient.CheckIsTor(context.Background(), inst.SocksAddr); err != nil {
		t.Fatalf("socks port from control port unusable: %v", err)
	}
	inst.Close()
	select {
	case <-inst.Exited():
	case <-time.After(5 * time.Second):
		t.Fatal("tor still running after Close")
	}
}

func TestStartReportsEarlyExit(t *testing.T) {
	t.Setenv("GONION_FAKE_TOR_MODE", "die")
	_, err := Start(context.Background(), Options{Tor: fakeCandidate(t), DataDir: t.TempDir(), Timeout: 30 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "same data directory") {
		t.Fatalf("got %v", err)
	}
}

func TestStartTimesOutWhenStuck(t *testing.T) {
	t.Setenv("GONION_FAKE_TOR_MODE", "stuck")
	start := time.Now()
	_, err := Start(context.Background(), Options{Tor: fakeCandidate(t), DataDir: t.TempDir(), Timeout: 2 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "did not finish connecting") {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatal("timeout not honoured")
	}
}

// --- discovery ---------------------------------------------------------

func writeTor(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, exeName())
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFindPicksNewestAndRejectsUntrusted(t *testing.T) {
	base := t.TempDir()
	older := writeTor(t, filepath.Join(base, "older"))
	newer := writeTor(t, filepath.Join(base, "newer"))
	fake := writeTor(t, filepath.Join(base, "fake"))
	ancient := writeTor(t, filepath.Join(base, "ancient"))
	outputs := map[string]string{
		older:   "Tor version 0.4.8.10.\n",
		newer:   "Tor version 0.4.9.2 (git-abc).\nmore text\n",
		fake:    "Evil version 9.9.9.9\n",
		ancient: "Tor version 0.4.7.16.\n",
	}
	// What each file claims to be, read from its bytes. The fake one claims
	// to be the newest, so it is tried first and must be caught when run.
	inFile := map[string]string{
		older: "0.4.8.10", newer: "0.4.9.2", fake: "0.5.0.0", ancient: "0.4.7.16",
	}
	ran := stubVersions(t, inFile, outputs)

	sep := string(os.PathListSeparator)
	t.Setenv("PATH", strings.Join([]string{filepath.Dir(older), "relative" + string(os.PathSeparator) + "bin", filepath.Dir(fake)}, sep))

	// newer is only reachable through the disk search.
	found, rejected := Find(context.Background(), FindOptions{Remembered: ancient, Searched: []string{newer}})
	if len(found) != 2 || found[0].Path != newer || found[0].Version.String() != "0.4.9.2" || found[1].Path != older {
		t.Fatalf("expected newest %s first, got %+v", newer, found)
	}
	reasons := map[string]string{}
	for _, r := range rejected {
		reasons[r.Path] = r.Reason
	}
	if !strings.Contains(reasons[fake], "does not identify as Tor") {
		t.Errorf("fake binary not rejected: %v", reasons)
	}
	if !strings.Contains(reasons[ancient], "older than the minimum") {
		t.Errorf("old binary not rejected: %v", reasons)
	}
	// Only the fake (newest claim) and the winner were run; the old and
	// the ancient ones never were.
	if got := strings.Join(*ran, ","); got != fake+","+newer {
		t.Errorf("ran %q, want only the fake then the winner", got)
	}

	// The remembered binary is only one candidate...
	found, _ = Find(context.Background(), FindOptions{Remembered: older, Searched: []string{newer}})
	if found[0].Path != newer {
		t.Fatal("remembered older Tor won over a newer one")
	}
	// ...while --tor-path means exactly that binary.
	found, _ = Find(context.Background(), FindOptions{Forced: older, Searched: []string{newer}})
	if len(found) != 1 || found[0].Path != older {
		t.Fatalf("forced path not honoured: %+v", found)
	}
}

// stubVersions replaces both version sources and records which binaries
// were run.
func stubVersions(t *testing.T, inFile, outputs map[string]string) *[]string {
	t.Helper()
	var ran []string
	origProbe, origRead := probeVersion, readVersion
	probeVersion = func(_ context.Context, c Candidate) (string, error) {
		ran = append(ran, c.Path)
		if out, ok := outputs[c.Path]; ok {
			return out, nil
		}
		return "", errors.New("not part of this test")
	}
	readVersion = func(p string) (Version, bool) {
		s, ok := inFile[p]
		if !ok {
			return Version{}, false
		}
		v, err := parseVersion(s)
		return v, err == nil
	}
	t.Cleanup(func() { probeVersion, readVersion = origProbe, origRead })
	return &ran
}

func TestFindRejectsVersionMismatchAndFallsBack(t *testing.T) {
	t.Setenv("PATH", "")
	base := t.TempDir()
	liar := writeTor(t, filepath.Join(base, "liar"))
	good := writeTor(t, filepath.Join(base, "good"))
	odd := writeTor(t, filepath.Join(base, "odd")) // version unreadable from file
	stubVersions(t,
		map[string]string{liar: "0.4.9.9", good: "0.4.8.20"},
		map[string]string{liar: "Tor version 0.4.8.1.\n", good: "Tor version 0.4.8.20.\n", odd: "Tor version 0.4.9.30.\n"})

	found, rejected := Find(context.Background(), FindOptions{Searched: []string{odd, liar, good}})
	if len(found) != 1 || found[0].Path != good {
		t.Fatalf("got %+v", found)
	}
	if len(rejected) != 1 || rejected[0].Path != liar || !strings.Contains(rejected[0].Reason, "file says 0.4.9.9") {
		t.Fatalf("got %+v", rejected)
	}

	// With nothing readable, unknown-version binaries are tried in order.
	found, _ = Find(context.Background(), FindOptions{Searched: []string{odd}})
	if len(found) != 1 || found[0].Version.String() != "0.4.9.30" {
		t.Fatalf("got %+v", found)
	}
}

func TestVersionFromBytes(t *testing.T) {
	rep := func(s string, n int) string { return strings.Repeat("\x00"+s+"\x00", n) }
	cases := []struct {
		data, want string // want "" = unknown
	}{
		// Typical layout: own version many times, a few others once.
		{rep("0.4.9.5", 10) + rep("0.4.9.1-alpha", 1) + rep("0.3.5.1", 1), "0.4.9.5"},
		{rep("0.4.9.1-alpha", 1) + rep("0.4.9.5", 12), "0.4.9.5"},
		{rep("0.4.8.13", 6) + rep("0.0.0.0", 4) + rep("0.1.2.17", 1), "0.4.8.13"}, // IPs ignored
		{rep("0.4.9.2-alpha", 6) + rep("0.4.8.1", 1), "0.4.9.2-alpha"},
		{"Tor version 0.4.8.13 (git-x). 0.4.8.13. 0.4.8.13,", "0.4.8.13"},
		{rep("0.4.8.13", 2), ""},                     // too few
		{rep("0.4.8.13", 4) + rep("0.4.9.1", 3), ""}, // not clearly ahead
		{rep("10.4.8.13", 9), ""},                    // part of a bigger number
		{rep("0.4.8.13.2", 9), ""},                   // five parts
		{rep("0.4.8.130000", 9), ""},                 // absurd part
		{"", ""},
	}
	for _, c := range cases {
		v, ok := versionFromBytes([]byte(c.data))
		got := ""
		if ok {
			got = v.String()
		}
		if got != c.want {
			t.Errorf("%q: got %q, want %q", truncate(c.data, 50), got, c.want)
		}
	}
}

func TestSearchFindsNestedTorAndSkipsJunk(t *testing.T) {
	root := t.TempDir()
	deep := writeTor(t, filepath.Join(root, "Apps", "Portable", "Tor Browser", "Browser", "TorBrowser", "Tor"))
	writeTor(t, filepath.Join(root, "proj", "node_modules", "x"))                             // skipped folder
	writeTor(t, filepath.Join(root, "a", "b", "c", "d", "e", "f", "g", "h", "i"))             // too deep
	if err := os.MkdirAll(filepath.Join(root, "Tor Browser", exeName()), 0o755); err != nil { // a folder named like tor
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		os.Symlink(root, filepath.Join(root, "loop")) // must not be followed
	}
	orig := searchRoots
	searchRoots = func() []string { return []string{root} }
	defer func() { searchRoots = orig }()

	res := Search(context.Background())
	if !res.Complete || len(res.Paths) != 1 || sameFileKey(res.Paths[0]) != sameFileKey(deep) {
		t.Fatalf("got %+v, want only %s", res, deep)
	}
}

func TestFullSearchGoesEverywhereTheQuickOneSkips(t *testing.T) {
	root := t.TempDir()
	deep := writeTor(t, filepath.Join(root, "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"))
	inCache := writeTor(t, filepath.Join(root, "proj", "node_modules", "x"))
	writeTor(t, filepath.Join(root, "$Recycle.Bin", "S-1")) // deleted files: skipped
	if runtime.GOOS != "windows" {
		os.Symlink(root, filepath.Join(root, "loop")) // must not be followed
	}
	origQuick, origFull := searchRoots, fullSearchRoots
	searchRoots = func() []string { return []string{root} }
	fullSearchRoots = func() []string { return []string{root} }
	defer func() { searchRoots, fullSearchRoots = origQuick, origFull }()

	if res := Search(context.Background()); len(res.Paths) != 0 {
		t.Fatalf("quick search should skip both, got %v", res.Paths)
	}
	calls := 0
	res := FullSearch(context.Background(), func(dirs int64, hits int) { calls++ })
	want := []string{sameFileKey(deep), sameFileKey(inCache)}
	var got []string
	for _, p := range res.Paths {
		got = append(got, sameFileKey(p))
	}
	sortStrings(got)
	sortStrings(want)
	if !res.Complete || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %+v, want %v", res, want)
	}
	if calls == 0 || res.Dirs < 12 {
		t.Fatalf("progress calls %d, dirs %d", calls, res.Dirs)
	}
}

func TestFullSearchStopsWhenCancelled(t *testing.T) {
	root := t.TempDir()
	writeTor(t, filepath.Join(root, "x"))
	orig := fullSearchRoots
	fullSearchRoots = func() []string { return []string{root} }
	defer func() { fullSearchRoots = orig }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := FullSearch(ctx, nil); res.Complete {
		t.Fatalf("cancelled scan reported complete: %+v", res)
	}
}

func TestFindConsidersFullScanResult(t *testing.T) {
	t.Setenv("PATH", "")
	base := t.TempDir()
	older := writeTor(t, filepath.Join(base, "older"))
	scanned := writeTor(t, filepath.Join(base, "deep", "scanned"))
	stubVersions(t,
		map[string]string{older: "0.4.8.10", scanned: "0.4.9.3"},
		map[string]string{scanned: "Tor version 0.4.9.3.\n"})
	found, _ := Find(context.Background(), FindOptions{Remembered: older, FullScan: scanned})
	if len(found) != 2 || found[0].Path != scanned || found[0].Source != "full scan" {
		t.Fatalf("got %+v", found)
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func TestDedupeRoots(t *testing.T) {
	a := filepath.Join(t.TempDir(), "a")
	got := dedupeRoots([]string{filepath.Join(a, "b"), a, a + "b"})
	if len(got) != 2 || got[0] != a || got[1] != a+"b" {
		t.Fatalf("got %v", got)
	}
}

func TestFindRejectsWritableBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not used on Windows")
	}
	p := writeTor(t, filepath.Join(t.TempDir(), "w"))
	os.Chmod(p, 0o777)
	_, rejected := Find(context.Background(), FindOptions{Forced: p})
	if len(rejected) != 1 || !strings.Contains(rejected[0].Reason, "writable by other users") {
		t.Fatalf("got %+v", rejected)
	}
}

func TestVersions(t *testing.T) {
	ok := map[string]string{
		"Tor version 0.4.8.13 (git-0123456789abcdef).\nThis build...": "0.4.8.13",
		"Tor version 0.4.9.11.":         "0.4.9.11",
		"Tor version 0.4.9.1-alpha.":    "0.4.9.1-alpha",
		"Tor version 0.5.0.0-rc (git).": "0.5.0.0-rc",
	}
	for in, want := range ok {
		v, err := ParseVersionOutput(in)
		if err != nil || v.String() != want {
			t.Errorf("%q: %v %v", in, v, err)
		}
	}
	for _, bad := range []string{"", "tor 0.4.8.1", "Tor version 0.4.8", "Tor version 0.4.8.x.", "Tor version 0.4.8.1-Al$ha", "Arti 1.2.3"} {
		if _, err := ParseVersionOutput(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	order := []string{"0.4.8.9", "0.4.8.10", "0.4.9.1-dev", "0.4.9.1-alpha", "0.4.9.1-rc", "0.4.9.1", "1.0.0.0"}
	for i := 1; i < len(order); i++ {
		a, _ := ParseVersionOutput("Tor version " + order[i-1] + ".")
		b, _ := ParseVersionOutput("Tor version " + order[i] + ".")
		if a.Compare(b) >= 0 || b.Compare(a) <= 0 {
			t.Errorf("%s should sort before %s", a, b)
		}
	}
}

// --- control protocol ----------------------------------------------------

func scriptedControl(t *testing.T, replies ...string) *control {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		r := bufio.NewReader(server)
		for _, rep := range replies {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			server.Write([]byte(rep))
		}
	}()
	t.Cleanup(func() { client.Close(); server.Close() })
	return &control{conn: client, r: bufio.NewReaderSize(client, maxControlLine)}
}

func TestControlReplies(t *testing.T) {
	c := scriptedControl(t,
		"250-a=1\r\n250-b=2\r\n250 OK\r\n",
		"250+config-text=\r\nline1\r\n..dot\r\n.\r\n250 OK\r\n",
		"552 Unrecognized key \"x\"\r\n",
		"garbage\r\n",
	)
	lines, err := c.do("GETINFO a b")
	if err != nil || len(lines) != 3 || lines[1] != "b=2" {
		t.Fatalf("%v %v", lines, err)
	}
	lines, err = c.do("GETINFO config-text")
	if err != nil || lines[0] != "config-text=line1\n.dot" {
		t.Fatalf("%q %v", lines, err)
	}
	if _, err := c.do("GETINFO x"); err == nil || !strings.Contains(err.Error(), "552") {
		t.Fatalf("error reply not reported: %v", err)
	}
	if _, err := c.do("X"); err == nil {
		t.Fatal("malformed reply accepted")
	}
	if _, err := c.do("A\r\nINJECTED"); err == nil {
		t.Fatal("command injection accepted")
	}
}

func TestControlRejectsHugeLine(t *testing.T) {
	c := scriptedControl(t, "250-"+strings.Repeat("a", maxControlLine+10)+"\r\n")
	if _, err := c.do("GETINFO x"); err == nil {
		t.Fatal("oversized line accepted")
	}
}

func TestParsers(t *testing.T) {
	p, s := parseBootstrap(`NOTICE BOOTSTRAP PROGRESS=45 TAG=loading_descriptors SUMMARY="Loading relay descriptors"`)
	if p != 45 || s != "Loading relay descriptors" {
		t.Fatalf("%d %q", p, s)
	}
	if p, _ := parseBootstrap("PROGRESS=999999"); p != 100 {
		t.Fatalf("progress not clamped: %d", p)
	}
	if a, err := parseListener(`"127.0.0.1:9150" "[::1]:9150"`); err != nil || a != "127.0.0.1:9150" {
		t.Fatalf("%s %v", a, err)
	}
	for _, bad := range []string{`"10.0.0.1:9050"`, `"127.0.0.1:0"`, `"unix:/x"`, ``} {
		if _, err := parseListener(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestRealDiscovery shows what this machine has; it runs only the winner.
// Opt-in: GONION_REAL_TOR=1.
func TestRealDiscovery(t *testing.T) {
	if os.Getenv("GONION_REAL_TOR") != "1" {
		t.Skip("set GONION_REAL_TOR=1 to search this machine")
	}
	res := Search(context.Background())
	t.Logf("search: %d files, complete=%v, took %s", len(res.Paths), res.Complete, res.Took)
	for _, p := range res.Paths {
		v, ok := fileVersion(p)
		t.Logf("  %s  file version %s (readable=%v)", p, v, ok)
	}
	found, rejected := Find(context.Background(), FindOptions{Searched: res.Paths})
	for _, c := range found {
		t.Logf("found %s %s (%s)", c.Version, c.Path, c.Source)
	}
	for _, r := range rejected {
		t.Logf("rejected %s: %s", r.Path, r.Reason)
	}
	if len(found) == 0 {
		t.Fatal("nothing usable found")
	}
}

// TestRealTor starts the newest Tor installed on this machine and waits
// for it to connect to the Tor network. Opt-in: GONION_REAL_TOR=1.
func TestRealTor(t *testing.T) {
	if os.Getenv("GONION_REAL_TOR") != "1" {
		t.Skip("set GONION_REAL_TOR=1 to start a real Tor (needs network access)")
	}
	found, rejected := Find(context.Background(), FindOptions{})
	for _, r := range rejected {
		t.Logf("rejected %s: %s", r.Path, r.Reason)
	}
	if len(found) == 0 {
		t.Fatal("no usable Tor installed")
	}
	t.Logf("using %s (%s, from %s)", found[0].Path, found[0].Version, found[0].Source)
	inst, err := Start(context.Background(), Options{
		Tor: found[0], DataDir: filepath.Join(t.TempDir(), "tor"), Timeout: 4 * time.Minute,
		Progress: func(p int, s string) { t.Logf("bootstrap %3d%% %s", p, s) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("socks %s, version status %q", inst.SocksAddr, inst.VersionStatus)
	if err := torclient.CheckIsTor(context.Background(), inst.SocksAddr); err != nil {
		t.Fatal(err)
	}
	inst.Close()
	select {
	case <-inst.Exited():
	case <-time.After(15 * time.Second):
		t.Fatal("real Tor still running after Close")
	}
}
