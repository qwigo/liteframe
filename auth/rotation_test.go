package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func rotationFixture(t *testing.T) (*FakeClock, *MemoryStore, string, *Session, time.Time) {
	t.Helper()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	store := NewMemoryStore(clock, 0, 0, nil)
	plain, rec, err := store.Create(context.Background(), CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	return clock, store, plain, rec, t0
}

func TestCompareRotationAcceptsCurrentRIDYoung(t *testing.T) {
	clock, store, plain, rec, t0 := rotationFixture(t)
	clock.Advance(time.Minute)

	out, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatalf("CompareRotation() error = %v", err)
	}
	if out.Status != RotationAccepted {
		t.Fatalf("Status = %v, want RotationAccepted", out.Status)
	}
	if out.IssuePendingToken {
		t.Fatal("IssuePendingToken = true, want false for a 1-minute-old current rid")
	}
	if out.PendingRID != "" {
		t.Fatalf("PendingRID = %q, want empty", out.PendingRID)
	}

	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.PendingID != "" {
		t.Fatalf("PendingID = %q, want empty", got.Rotation.PendingID)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}
}

func TestCompareRotationIssuesPendingOnceAtTenMinutes(t *testing.T) {
	clock, store, plain, rec, t0 := rotationFixture(t)
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); err != nil {
		t.Fatal(err)
	}
	clock.Advance(10 * time.Minute)

	out1, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatalf("first CompareRotation() error = %v", err)
	}
	if out1.Status != RotationAccepted {
		t.Fatalf("first Status = %v, want RotationAccepted", out1.Status)
	}
	if !out1.IssuePendingToken || out1.PendingRID == "" {
		t.Fatalf("first outcome = %+v, want IssuePendingToken with a pending rid", out1)
	}
	if out1.PendingRID == rec.Rotation.CurrentID {
		t.Fatal("pending rid must not equal the current rid")
	}

	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.PendingID != out1.PendingRID {
		t.Fatalf("stored PendingID = %q, want %q", got.Rotation.PendingID, out1.PendingRID)
	}
	if got.Rotation.CurrentID != rec.Rotation.CurrentID {
		t.Fatalf("CurrentID changed to %q, want %q", got.Rotation.CurrentID, rec.Rotation.CurrentID)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}

	out2, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatalf("second CompareRotation() error = %v", err)
	}
	if out2.Status != RotationAccepted {
		t.Fatalf("second Status = %v, want RotationAccepted", out2.Status)
	}
	if !out2.IssuePendingToken {
		t.Fatal("second call must re-send the same pending token")
	}
	if out2.PendingRID != out1.PendingRID {
		t.Fatalf("second PendingRID = %q, want the same %q", out2.PendingRID, out1.PendingRID)
	}

	got, err = store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.PendingID != out1.PendingRID {
		t.Fatalf("pending was replaced: %q vs %q", got.Rotation.PendingID, out1.PendingRID)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}
}

func TestCompareRotationPromotesPendingOnce(t *testing.T) {
	clock, store, plain, rec, t0 := rotationFixture(t)
	clock.Advance(RotationInterval)
	out, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatal(err)
	}
	pending := out.PendingRID
	oldCurrent := rec.Rotation.CurrentID

	promoted, err := store.CompareRotation(context.Background(), plain, pending)
	if err != nil {
		t.Fatalf("promote CompareRotation() error = %v", err)
	}
	if promoted.Status != RotationAccepted {
		t.Fatalf("promote Status = %v, want RotationAccepted", promoted.Status)
	}
	if promoted.IssuePendingToken {
		t.Fatal("promote must not issue another pending token")
	}

	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.CurrentID != pending {
		t.Fatalf("CurrentID = %q, want pending %q", got.Rotation.CurrentID, pending)
	}
	if got.Rotation.PendingID != "" {
		t.Fatalf("PendingID = %q, want empty after promote", got.Rotation.PendingID)
	}
	if got.Rotation.PreviousID != oldCurrent {
		t.Fatalf("PreviousID = %q, want old current %q", got.Rotation.PreviousID, oldCurrent)
	}
	wantUntil := clock.Now().Add(PreviousRIDWindow)
	if !got.Rotation.PreviousUntil.Equal(wantUntil) {
		t.Fatalf("PreviousUntil = %v, want %v", got.Rotation.PreviousUntil, wantUntil)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}

	again, err := store.CompareRotation(context.Background(), plain, pending)
	if err != nil {
		t.Fatal(err)
	}
	if again.Status != RotationAccepted {
		t.Fatalf("second present of promoted rid Status = %v, want RotationAccepted", again.Status)
	}
	got, err = store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.CurrentID != pending || got.Rotation.PendingID != "" {
		t.Fatalf("second promote mutated rotation: %+v", got.Rotation)
	}
	if got.Rotation.PreviousID != oldCurrent {
		t.Fatalf("PreviousID changed after presenting current: %q", got.Rotation.PreviousID)
	}
}

func TestCompareRotationPreviousWindow(t *testing.T) {
	clock, store, plain, rec, _ := rotationFixture(t)
	clock.Advance(RotationInterval)
	out, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatal(err)
	}
	oldCurrent := rec.Rotation.CurrentID
	if _, err := store.CompareRotation(context.Background(), plain, out.PendingRID); err != nil {
		t.Fatal(err)
	}

	clock.Advance(59 * time.Second)
	prev, err := store.CompareRotation(context.Background(), plain, oldCurrent)
	if err != nil {
		t.Fatalf("previous at +59s error = %v", err)
	}
	if prev.Status != RotationAccepted {
		t.Fatalf("previous at +59s Status = %v, want RotationAccepted", prev.Status)
	}
	if prev.IssuePendingToken {
		t.Fatal("previous accept must not issue a pending token")
	}

	clock.Advance(2 * time.Second) // +61s from promote
	expired, err := store.CompareRotation(context.Background(), plain, oldCurrent)
	if err != nil {
		t.Fatalf("previous at +61s error = %v", err)
	}
	if expired.Status != RotationReuse {
		t.Fatalf("previous at +61s Status = %v, want RotationReuse", expired.Status)
	}
}

func TestCompareRotationUnknownRIDRevokes(t *testing.T) {
	_, store, plain, rec, _ := rotationFixture(t)

	out, err := store.CompareRotation(context.Background(), plain, "stolen-old")
	if err != nil {
		t.Fatalf("CompareRotation(stolen-old) error = %v", err)
	}
	if out.Status != RotationReuse {
		t.Fatalf("Status = %v, want RotationReuse", out.Status)
	}
	if out.IssuePendingToken {
		t.Fatal("reuse must not issue a pending token")
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Check after reuse error = %v, want ErrNoSession", err)
	}

	// The original current rid must also fail: the session is gone.
	_, err = store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("CompareRotation after revoke error = %v, want ErrNoSession", err)
	}
}
