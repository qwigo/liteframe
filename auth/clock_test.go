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

func TestRealClockNowIsCloseToTimeNow(t *testing.T) {
	var clock RealClock
	before := time.Now()
	got := clock.Now()
	after := time.Now()
	if got.Before(before.Add(-time.Second)) || got.After(after.Add(time.Second)) {
		t.Fatalf("RealClock.Now() = %v, want within 1s of %v..%v", got, before, after)
	}
}
