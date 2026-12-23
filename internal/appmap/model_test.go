package appmap

import (
	"testing"
	"time"
)

func TestEvidenceNeedsIndependentSources(t *testing.T) {
	var ev Evidence
	now := time.Now()
	for range 100 {
		ev.add(1, now, 3, 5)
	}
	if ev.Confirmed || ev.Sources != 1 || ev.Count != 100 {
		t.Fatalf("one source must not confirm a fact alone: %+v", ev)
	}
	ev.add(2, now, 3, 5)
	ev.add(3, now, 3, 5)
	if !ev.Confirmed || ev.Sources != 3 {
		t.Fatalf("want confirmed by 3 sources, got %+v", ev)
	}
	for s := range uint64(20) {
		ev.add(s, now, 3, 5)
	}
	if ev.Sources != 5 || ev.Hashes != nil {
		t.Fatalf("want counting to stop at 5 and hashes to be dropped, got %+v", ev)
	}
}

func TestEvidenceMerge(t *testing.T) {
	var a, b Evidence
	now := time.Now()
	a.add(1, now, 3, 5)
	a.add(2, now, 3, 5)
	b.add(2, now, 3, 5)
	a.merge(b, 3, 5)
	if a.Confirmed || a.Sources != 2 || a.Count != 3 {
		t.Fatalf("a shared source must count once, got %+v", a)
	}
	for s := range uint64(9) {
		b.add(s, now, 3, 5)
	}
	a.merge(b, 3, 5)
	if !a.Confirmed || a.Sources != 5 || a.Hashes != nil {
		t.Fatalf("got %+v", a)
	}
}

func TestRoundSize(t *testing.T) {
	for in, want := range map[int]int{-1: 0, 0: 0, 1: 1, 2: 2, 3: 4, 8: 8, 9: 16, 1000: 1024} {
		if got := roundSize(in); got != want {
			t.Errorf("roundSize(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestLimitIgnoresLoneOutlier(t *testing.T) {
	var hi, lo Limit
	for _, v := range []float64{1e9, 5, 1e12} {
		hi.raise(1, v, 3)
	}
	if hi.Confirmed {
		t.Fatal("one source must not set a limit alone")
	}
	hi.raise(2, 50, 3)
	hi.raise(3, 40, 3)
	hi.raise(4, 45, 3)
	if !hi.Confirmed || hi.Value != 45 {
		t.Fatalf("got %+v, want 45, which three sources reached", hi)
	}
	for s, v := range map[uint64]float64{1: -99, 2: 1, 3: 2, 4: 3} {
		lo.lower(s, v, 3)
	}
	if !lo.Confirmed || lo.Value != 2 {
		t.Fatalf("got %+v, want 2", lo)
	}
}
