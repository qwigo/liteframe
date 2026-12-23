// Package storetest is the Store contract for Postgres (#12) and Redis (#13).
// Call Run from each backend's tests. Memory-only hooks (FailNext, mutex
// atomicity) stay in auth/memory_test.go.
package storetest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/qwigo/liteframe/auth"
)

// Factory builds an empty Store for one test. The store must honor clk, idle,
// and absolute. status may be nil.
type Factory func(t *testing.T, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) auth.Store

type stubStatus struct {
	disabled bool
	err      error
}

func (s stubStatus) Disabled(ctx context.Context, accountID, userID string) (bool, error) {
	return s.disabled, s.err
}

// Run exercises spec §4 and §10 store methods: Create, Check, timeouts,
// last-seen throttle, Revoke, RevokeAllForUser, RevokeByPublicID,
// CompareRotation, and ListForUser. It does not cover MemoryStore.FailNext.
func Run(t *testing.T, newStore Factory) {
	t.Helper()
	t.Run("create_check", func(t *testing.T) { testCreateCheck(t, newStore) })
	t.Run("mismatch_timeouts_disabled", func(t *testing.T) { testCheckRejects(t, newStore) })
	t.Run("last_seen", func(t *testing.T) { testLastSeen(t, newStore) })
	t.Run("revoke", func(t *testing.T) { testRevoke(t, newStore) })
	t.Run("revoke_by_public_id", func(t *testing.T) { testRevokeByPublicID(t, newStore) })
	t.Run("compare_rotation", func(t *testing.T) { testCompareRotation(t, newStore) })
	t.Run("list", func(t *testing.T) { testList(t, newStore) })
	t.Run("list_omits_expired", func(t *testing.T) { testListOmitsExpired(t, newStore) })
	t.Run("create_rejects_empty_ids", func(t *testing.T) { testCreateRejectsEmptyIDs(t, newStore) })
	t.Run("errors_omit_session_id", func(t *testing.T) { testErrorsOmitSessionID(t, newStore) })
}

func testCreateCheck(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := newStore(t, clock, 0, 0, nil)

	id1, rec, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if id1 == "" {
		t.Fatal("Create() returned empty session ID")
	}
	if rec == nil {
		t.Fatal("Create() record = nil")
	}
	if rec.AccountID != "acct_1" || rec.UserID != "user_1" {
		t.Fatalf("record IDs = %s/%s, want acct_1/user_1", rec.AccountID, rec.UserID)
	}
	if rec.PublicID == "" || rec.PublicID == id1 {
		t.Fatalf("PublicID = %q, want a non-empty value distinct from the session ID", rec.PublicID)
	}

	got, err := store.Check(ctx, id1, "acct_1", "user_1")
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if got == nil || got.PublicID != rec.PublicID {
		t.Fatalf("Check() = %+v, want public ID %q", got, rec.PublicID)
	}

	_, err = store.Check(ctx, rand.Text(), "acct_1", "user_1")
	if !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(unknown) error = %v, want ErrNoSession", err)
	}

	id2, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatalf("second Create() error = %v", err)
	}
	if id2 == "" || id2 == id1 {
		t.Fatalf("second Create() ID = %q, want a different non-empty ID from %q", id2, id1)
	}
}

func testCheckRejects(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	t.Run("account mismatch", func(t *testing.T) {
		clock := &auth.FakeClock{}
		clock.Set(t0)
		store := newStore(t, clock, 0, 0, nil)
		id, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Check(ctx, id, "acct_other", "user_1")
		if !errors.Is(err, auth.ErrNoSession) {
			t.Fatalf("Check(other account) error = %v, want ErrNoSession", err)
		}
	})

	t.Run("user mismatch", func(t *testing.T) {
		clock := &auth.FakeClock{}
		clock.Set(t0)
		store := newStore(t, clock, 0, 0, nil)
		id, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Check(ctx, id, "acct_1", "user_other")
		if !errors.Is(err, auth.ErrNoSession) {
			t.Fatalf("Check(other user) error = %v, want ErrNoSession", err)
		}
	})

	t.Run("idle timeout", func(t *testing.T) {
		clock := &auth.FakeClock{}
		clock.Set(t0)
		store := newStore(t, clock, time.Hour, 12*time.Hour, nil)
		id, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Hour + time.Second)
		_, err = store.Check(ctx, id, "acct_1", "user_1")
		if !errors.Is(err, auth.ErrNoSession) {
			t.Fatalf("Check after idle timeout error = %v, want ErrNoSession", err)
		}
	})

	t.Run("absolute timeout", func(t *testing.T) {
		clock := &auth.FakeClock{}
		clock.Set(t0)
		store := newStore(t, clock, 24*time.Hour, 12*time.Hour, nil)
		id, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(12*time.Hour + time.Second)
		_, err = store.Check(ctx, id, "acct_1", "user_1")
		if !errors.Is(err, auth.ErrNoSession) {
			t.Fatalf("Check after absolute timeout error = %v, want ErrNoSession", err)
		}
	})

	t.Run("disabled principal", func(t *testing.T) {
		clock := &auth.FakeClock{}
		clock.Set(t0)
		store := newStore(t, clock, 0, 0, stubStatus{disabled: true})
		id, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Check(ctx, id, "acct_1", "user_1")
		if !errors.Is(err, auth.ErrNoSession) {
			t.Fatalf("Check(disabled) error = %v, want ErrNoSession", err)
		}
	})

	t.Run("status checker error is not ErrNoSession", func(t *testing.T) {
		clock := &auth.FakeClock{}
		clock.Set(t0)
		store := newStore(t, clock, 0, 0, stubStatus{err: io.ErrUnexpectedEOF})
		id, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Check(ctx, id, "acct_1", "user_1")
		if err == nil {
			t.Fatal("Check() error = nil, want status checker error")
		}
		if errors.Is(err, auth.ErrNoSession) {
			t.Fatal("status checker error must not be converted to ErrNoSession")
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("Check() error = %v, want io.ErrUnexpectedEOF", err)
		}
	})
}

func testLastSeen(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &auth.FakeClock{}
	clock.Set(t0)
	store := newStore(t, clock, 0, 0, nil)
	id, rec, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	if !rec.LastSeenAt.Equal(t0) {
		t.Fatalf("Create last-seen = %v, want %v", rec.LastSeenAt, t0)
	}

	clock.Advance(30 * time.Second)
	got, err := store.Check(ctx, id, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastSeenAt.Equal(t0) {
		t.Fatalf("last-seen after 30s = %v, want unchanged %v", got.LastSeenAt, t0)
	}

	clock.Advance(31 * time.Second)
	got, err = store.Check(ctx, id, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Now()
	if !got.LastSeenAt.Equal(now) {
		t.Fatalf("last-seen after 61s = %v, want %v", got.LastSeenAt, now)
	}
}

func testRevoke(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := newStore(t, clock, 0, 0, nil)

	a1, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	a2, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	b1, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_b"})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.Revoke(ctx, a1); err != nil {
		t.Fatalf("Revoke(A1) error = %v", err)
	}
	if _, err := store.Check(ctx, a1, "acct_1", "user_a"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(revoked A1) error = %v, want ErrNoSession", err)
	}
	if _, err := store.Check(ctx, a2, "acct_1", "user_a"); err != nil {
		t.Fatalf("Check(A2) error = %v, want nil", err)
	}
	if _, err := store.Check(ctx, b1, "acct_1", "user_b"); err != nil {
		t.Fatalf("Check(B1) error = %v, want nil", err)
	}

	if err := store.Revoke(ctx, a1); err != nil {
		t.Fatalf("Revoke(unknown/already-revoked) error = %v, want nil (idempotent)", err)
	}

	if err := store.RevokeAllForUser(ctx, "acct_1", "user_a"); err != nil {
		t.Fatalf("RevokeAllForUser(A) error = %v", err)
	}
	if _, err := store.Check(ctx, a2, "acct_1", "user_a"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(A2 after sign-out-everywhere) error = %v, want ErrNoSession", err)
	}
	if _, err := store.Check(ctx, b1, "acct_1", "user_b"); err != nil {
		t.Fatalf("Check(B1 after A's sign-out-everywhere) error = %v, want nil", err)
	}
}

func testRevokeByPublicID(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := newStore(t, clock, 0, 0, nil)

	a1, recA1, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	a2, recA2, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	b1, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_b"})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.RevokeByPublicID(ctx, "acct_1", "user_a", recA1.PublicID); err != nil {
		t.Fatalf("RevokeByPublicID(A1) error = %v", err)
	}
	if _, err := store.Check(ctx, a1, "acct_1", "user_a"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(revoked A1 by public ID) error = %v, want ErrNoSession", err)
	}
	if _, err := store.Check(ctx, a2, "acct_1", "user_a"); err != nil {
		t.Fatalf("Check(A2) error = %v, want nil", err)
	}
	if _, err := store.Check(ctx, b1, "acct_1", "user_b"); err != nil {
		t.Fatalf("Check(B1) error = %v, want nil", err)
	}
	if err := store.RevokeByPublicID(ctx, "acct_1", "user_b", recA2.PublicID); err != nil {
		t.Fatalf("cross-user RevokeByPublicID error = %v", err)
	}
	if _, err := store.Check(ctx, a2, "acct_1", "user_a"); err != nil {
		t.Fatalf("A2 revoked by user_b public ID: %v", err)
	}
}

func testCompareRotation(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &auth.FakeClock{}
	clock.Set(t0)
	store := newStore(t, clock, 0, 0, nil)
	plain, rec, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	full := rec.LastFullSignIn

	clock.Advance(time.Minute)
	out, err := store.CompareRotation(ctx, plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != auth.RotationAccepted || out.IssuePendingToken {
		t.Fatalf("young current outcome = %+v, want accepted without pending", out)
	}

	clock.Advance(9 * time.Minute)
	out, err = store.CompareRotation(ctx, plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != auth.RotationAccepted || !out.IssuePendingToken || out.PendingRID == "" {
		t.Fatalf("10-minute current outcome = %+v, want pending issued", out)
	}
	pending := out.PendingRID
	out2, err := store.CompareRotation(ctx, plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatal(err)
	}
	if out2.PendingRID != pending {
		t.Fatalf("pending replaced: %q vs %q", out2.PendingRID, pending)
	}

	promoted, err := store.CompareRotation(ctx, plain, pending)
	if err != nil {
		t.Fatal(err)
	}
	if promoted.Status != auth.RotationAccepted {
		t.Fatalf("promote status = %v", promoted.Status)
	}
	got, err := store.Check(ctx, plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.CurrentID != pending || got.Rotation.PendingID != "" {
		t.Fatalf("after promote rotation = %+v", got.Rotation)
	}
	if !got.LastFullSignIn.Equal(full) {
		t.Fatalf("LastFullSignIn changed: %v vs %v", got.LastFullSignIn, full)
	}

	reuse, err := store.CompareRotation(ctx, plain, "stolen-old")
	if err != nil {
		t.Fatal(err)
	}
	if reuse.Status != auth.RotationReuse {
		t.Fatalf("stolen rid status = %v, want RotationReuse", reuse.Status)
	}
	if _, err := store.Check(ctx, plain, "acct_1", "user_1"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check after reuse = %v, want ErrNoSession", err)
	}
}

func testList(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := newStore(t, clock, 0, 0, nil)

	id1, rec1, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	id2, rec2, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_b"}); err != nil {
		t.Fatal(err)
	}

	infos, err := store.ListForUser(ctx, "acct_1", "user_a")
	if err != nil {
		t.Fatalf("ListForUser() error = %v", err)
	}
	if len(infos) != 2 {
		t.Fatalf("ListForUser() len = %d, want 2", len(infos))
	}
	if infos[0].PublicID == infos[1].PublicID {
		t.Fatal("listed public IDs must be unique per session")
	}
	seen := map[string]bool{rec1.PublicID: false, rec2.PublicID: false}
	for _, info := range infos {
		if _, ok := seen[info.PublicID]; !ok {
			t.Fatalf("unexpected public ID %q", info.PublicID)
		}
		seen[info.PublicID] = true
		if info.DeviceBound {
			t.Fatal("DeviceBound = true, want false before registration")
		}
		dump := fmt.Sprintf("%#v", info)
		for _, secret := range []string{id1, id2} {
			if secret != "" && strings.Contains(dump, secret) {
				t.Fatalf("SessionInfo %#v contains session ID", info)
			}
		}
	}
	for pub, found := range seen {
		if !found {
			t.Fatalf("missing public ID %q in listing", pub)
		}
	}
}

func testListOmitsExpired(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &auth.FakeClock{}
	clock.Set(t0)
	store := newStore(t, clock, time.Hour, 12*time.Hour, nil)
	if _, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour + time.Second)
	infos, err := store.ListForUser(ctx, "acct_1", "user_1")
	if err != nil {
		t.Fatalf("ListForUser() error = %v", err)
	}
	if len(infos) != 0 {
		t.Fatalf("ListForUser after idle timeout len = %d, want 0", len(infos))
	}
}

func testCreateRejectsEmptyIDs(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := newStore(t, clock, 0, 0, nil)
	cases := []auth.CreateSession{
		{AccountID: "", UserID: "user_1"},
		{AccountID: "acct_1", UserID: ""},
		{AccountID: "", UserID: ""},
	}
	for _, in := range cases {
		id, rec, err := store.Create(ctx, in)
		if err == nil {
			t.Fatalf("Create(%q, %q) error = nil, want error", in.AccountID, in.UserID)
		}
		if errors.Is(err, auth.ErrNoSession) {
			t.Fatal("empty Create must not return ErrNoSession")
		}
		if id != "" || rec != nil {
			t.Fatalf("Create empty IDs returned id=%q rec=%v", id, rec)
		}
	}
}

func testErrorsOmitSessionID(t *testing.T, newStore Factory) {
	t.Helper()
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := newStore(t, clock, 0, 0, nil)
	id, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Check(ctx, id, "acct_other", "user_1")
	if !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check mismatch error = %v, want ErrNoSession", err)
	}
	if strings.Contains(err.Error(), id) {
		t.Fatalf("error leaked session ID: %v", err)
	}
	_, err = store.Check(ctx, id+"x", "acct_1", "user_1")
	if !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check unknown error = %v, want ErrNoSession", err)
	}
	if strings.Contains(err.Error(), id) || strings.Contains(err.Error(), id+"x") {
		t.Fatalf("error leaked session ID: %v", err)
	}
}
