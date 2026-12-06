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

func TestVariedCoversExactlyAndVaries(t *testing.T) {
	seq := int64(0)
	rnd := func(n int64) int64 {
		seq = (seq*6364136223846793005 + 1442695040888963407) & (1<<62 - 1)
		return seq % n
	}
	for _, tc := range []struct{ total, size int64 }{{1, 1}, {10, 3}, {10, 100}, {100 << 20, 4 << 20}, {7, 2}} {
		chunks, err := Varied(tc.total, tc.size, rnd)
		if err != nil {
			t.Fatal(err)
		}
		var next int64
		lens := map[int64]bool{}
		for i, c := range chunks {
			if c.Start != next || c.End < c.Start {
				t.Fatalf("%+v: bad chunk %+v", tc, c)
			}
			hi := tc.size + tc.size/2
			if c.Len() > hi {
				t.Fatalf("%+v: chunk %d too long: %d", tc, i, c.Len())
			}
			if i < len(chunks)-1 && c.Len() < max(tc.size/2, 1) {
				t.Fatalf("%+v: chunk %d too short: %d", tc, i, c.Len())
			}
			lens[c.Len()] = true
			next = c.End + 1
		}
		if next != tc.total {
			t.Fatalf("%+v: covered %d bytes", tc, next)
		}
		if tc.total == 100<<20 && len(lens) < 5 {
			t.Fatalf("sizes barely vary: %v", lens)
		}
	}
}

func TestVariedRejects(t *testing.T) {
	rnd := func(n int64) int64 { return 0 }
	if _, err := Varied(10, 0, rnd); err == nil {
		t.Fatal("zero size accepted")
	}
	if _, err := Varied(-1, 1, rnd); err == nil {
		t.Fatal("negative total accepted")
	}
	if _, err := Varied(3*MaxChunks, 2, rnd); err == nil {
		t.Fatal("chunk cap not enforced")
	}
	if _, err := Varied(1<<62, 1<<61, rnd); err != nil {
		t.Fatal(err)
	}
}

func TestStealthSize(t *testing.T) {
	if got := StealthSize(100, 2); got != minStealthChunk {
		t.Fatalf("small file: %d", got)
	}
	if got := StealthSize(1<<40, 2); got != maxStealthChunk {
		t.Fatalf("huge file: %d", got)
	}
	if got := StealthSize(400<<20, 2); got != 100<<20 {
		t.Fatalf("400MiB/2 workers: %d", got)
	}
}
