package onion

import (
	"crypto/rand"
	"strings"
	"testing"
)

// The Tor Project's own published onion address.
const torProject = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"

func TestValidate(t *testing.T) {
	pub := make([]byte, 32)
	rand.Read(pub)
	gen := Encode(pub)
	for _, ok := range []string{torProject, strings.ToUpper(torProject), "www." + torProject, torProject + ".", gen} {
		if err := Validate(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	typo := []byte(torProject)
	typo[5] = 'b'
	bad := map[string]string{
		"typo":      string(typo),
		"v2":        "expyuzz4wqqyqhjn.onion",
		"short":     "abc.onion",
		"bad chars": strings.Repeat("1", 56) + ".onion",
		"not onion": "example.com",
		"bare":      "onion",
	}
	for name, host := range bad {
		if err := Validate(host); err == nil {
			t.Errorf("%s (%s): accepted", name, host)
		}
	}
}

func TestIsOnion(t *testing.T) {
	for host, want := range map[string]bool{torProject: true, "X.ONION": true, "x.onion.": true, "onion.example.com": false, "example.com": false} {
		if IsOnion(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
}

func FuzzValidate(f *testing.F) {
	f.Add(torProject)
	f.Fuzz(func(t *testing.T, s string) { _ = Validate(s) })
}
