package httprange

import "testing"

func TestParse(t *testing.T) {
	good := map[string]ContentRange{
		"bytes 0-0/1":            {0, 0, 1},
		"bytes 100-199/500":      {100, 199, 500},
		"BYTES 0-9/*":            {0, 9, -1},
		"bytes */0":              {-1, -1, 0},
		"bytes */12345":          {-1, -1, 12345},
		"Bytes 5-5/999999999999": {5, 5, 999999999999},
	}
	for in, want := range good {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v, %v; want %+v", in, got, err, want)
		}
	}
	bad := []string{
		"", "bytes", "bytes ", "bytes 0-0", "bytes 0-0/", "bytes */*", "bytes 5-4/10",
		"bytes 0-10/10", "bytes -1-5/10", "bytes 0-5/-1", "bytes +0-5/10", "bytes 0x1-5/10",
		"bytes  0-5/10", "bytes 0-5/10 ", "items 0-5/10", "bytes 0-5/10/10",
		"bytes 0-1234567890123456789/9999999999999999999", "bytes 0--5/10", "bytes 0-5 /10",
	}
	for _, in := range bad {
		if got, err := Parse(in); err == nil {
			t.Errorf("%q: accepted as %+v", in, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"bytes 0-0/1", "bytes */0", "bytes 1-2/*", "x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		cr, err := Parse(s)
		if err != nil {
			return
		}
		if cr.First == -1 {
			if cr.Last != -1 || cr.Total < 0 {
				t.Fatalf("bad unsatisfied form %+v from %q", cr, s)
			}
			return
		}
		if cr.First < 0 || cr.First > cr.Last || (cr.Total >= 0 && cr.Last >= cr.Total) || cr.Total < -1 {
			t.Fatalf("invariant broken %+v from %q", cr, s)
		}
	})
}
