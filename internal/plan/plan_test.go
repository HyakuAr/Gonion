package plan

import "testing"

func TestBySizeCoversExactly(t *testing.T) {
	for _, tc := range []struct{ total, size int64 }{{1, 1}, {10, 3}, {10, 10}, {10, 100}, {3<<20 + 5, 1 << 20}} {
		chunks, err := BySize(tc.total, tc.size)
		if err != nil {
			t.Fatal(err)
		}
		var next int64
		for _, c := range chunks {
			if c.Start != next || c.End < c.Start || c.Len() > tc.size {
				t.Fatalf("%+v: bad chunk %+v", tc, c)
			}
			next = c.End + 1
		}
		if next != tc.total {
			t.Fatalf("%+v: covered %d bytes", tc, next)
		}
	}
}

func TestBySizeRejects(t *testing.T) {
	if _, err := BySize(10, 0); err == nil {
		t.Fatal("zero size accepted")
	}
	if _, err := BySize(-1, 1); err == nil {
		t.Fatal("negative total accepted")
	}
	if _, err := BySize(MaxChunks+1, 1); err == nil {
		t.Fatal("chunk cap not enforced")
	}
	if c, err := BySize(0, 1); err != nil || len(c) != 0 {
		t.Fatal("empty file should give no chunks")
	}
	// Huge values must not overflow.
	if _, err := BySize(1<<62, 1<<61); err != nil {
		t.Fatal(err)
	}
}

func TestAutoSize(t *testing.T) {
	if got := AutoSize(100, 8); got != minAutoChunk {
		t.Fatalf("small file: %d", got)
	}
	if got := AutoSize(1<<40, 8); got != maxAutoChunk {
		t.Fatalf("huge file: %d", got)
	}
	if got := AutoSize(64<<20, 2); got != 8<<20 {
		t.Fatalf("64MiB/2 workers: %d", got)
	}
	if got := AutoSize(64<<20, 0); got != 16<<20 {
		t.Fatalf("zero workers clamps to 1: %d", got)
	}
}
