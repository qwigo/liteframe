package auth

import (
	"testing"
	"time"
)

func TestFakeClockSetAndAdvance(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	if got := clock.Now(); !got.Equal(t0) {
		t.Fatalf("Now() = %v, want %v", got, t0)
	}
	clock.Advance(5 * time.Second)
	want := t0.Add(5 * time.Second)
	if got := clock.Now(); !got.Equal(want) {
		t.Fatalf("Now() after Advance = %v, want %v", got, want)
	}
}

func TestFakeClockAfter(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	ch := clock.After(time.Minute)
	select {
	case <-ch:
		t.Fatal("After fired before Advance")
	default:
	}
	clock.Advance(time.Minute)
	select {
	case got := <-ch:
		if !got.Equal(t0.Add(time.Minute)) {
			t.Fatalf("After received %v, want %v", got, t0.Add(time.Minute))
		}
	default:
		t.Fatal("After did not fire after Advance")
	}
}

func TestRealClockNowIsCloseToTimeNow(t *testing.T) {
	var clock RealClock
	before := time.Now()
	got := clock.Now()
	after := time.Now()
	if got.Before(before.Add(-time.Second)) || got.After(after.Add(time.Second)) {
		t.Fatalf("RealClock.Now() = %v, want within 1s of %v..%v", got, before, after)
	}
}
