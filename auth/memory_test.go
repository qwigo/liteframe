package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubStatus struct {
	disabled bool
	err      error
}

func (s stubStatus) Disabled(ctx context.Context, accountID, userID string) (bool, error) {
	return s.disabled, s.err
}

func TestMemoryStoreCreateCheck(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)

	id1, rec, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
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
	wantHash := sha256.Sum256([]byte(id1))
	if rec.IDHash != wantHash {
		t.Fatal("record IDHash is not SHA-256 of the plaintext session ID")
	}
	if !store.debugHasPlain(id1) {
		t.Fatal("store does not look up the session by SHA-256 of the plaintext ID")
	}
	if store.debugHasPlain(id1 + "x") {
		t.Fatal("store reported a hash for an unknown plaintext ID")
	}

	got, err := store.Check(ctx, id1, "acct_1", "user_1")
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if got == nil || got.PublicID != rec.PublicID {
		t.Fatalf("Check() = %+v, want public ID %q", got, rec.PublicID)
	}

	unknown := rand.Text()
	_, err = store.Check(ctx, unknown, "acct_1", "user_1")
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("Check(unknown) error = %v, want ErrNoSession", err)
	}

	id2, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatalf("second Create() error = %v", err)
	}
	if id2 == "" || id2 == id1 {
		t.Fatalf("second Create() ID = %q, want a different non-empty ID from %q", id2, id1)
	}
}

func TestMemoryStoreCheckRejectsMismatchTimeoutsDisabled(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	t.Run("account mismatch", func(t *testing.T) {
		clock := &FakeClock{}
		clock.Set(t0)
		store := NewMemoryStore(clock, 0, 0, nil)
		id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Check(ctx, id, "acct_other", "user_1")
		if !errors.Is(err, ErrNoSession) {
			t.Fatalf("Check(other account) error = %v, want ErrNoSession", err)
		}
	})

	t.Run("user mismatch", func(t *testing.T) {
		clock := &FakeClock{}
		clock.Set(t0)
		store := NewMemoryStore(clock, 0, 0, nil)
		id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Check(ctx, id, "acct_1", "user_other")
		if !errors.Is(err, ErrNoSession) {
			t.Fatalf("Check(other user) error = %v, want ErrNoSession", err)
		}
	})

	t.Run("idle timeout", func(t *testing.T) {
		clock := &FakeClock{}
		clock.Set(t0)
		store := NewMemoryStore(clock, time.Hour, 12*time.Hour, nil)
		id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Hour + time.Second)
		_, err = store.Check(ctx, id, "acct_1", "user_1")
		if !errors.Is(err, ErrNoSession) {
			t.Fatalf("Check after idle timeout error = %v, want ErrNoSession", err)
		}
	})

	t.Run("absolute timeout", func(t *testing.T) {
		clock := &FakeClock{}
		clock.Set(t0)
		// Idle longer than absolute so last-seen remaining "fresh" cannot save it.
		store := NewMemoryStore(clock, 24*time.Hour, 12*time.Hour, nil)
		id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(12*time.Hour + time.Second)
		_, err = store.Check(ctx, id, "acct_1", "user_1")
		if !errors.Is(err, ErrNoSession) {
			t.Fatalf("Check after absolute timeout error = %v, want ErrNoSession", err)
		}
	})

	t.Run("disabled principal", func(t *testing.T) {
		clock := &FakeClock{}
		clock.Set(t0)
		store := NewMemoryStore(clock, 0, 0, stubStatus{disabled: true})
		id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Check(ctx, id, "acct_1", "user_1")
		if !errors.Is(err, ErrNoSession) {
			t.Fatalf("Check(disabled) error = %v, want ErrNoSession", err)
		}
	})

	t.Run("status checker error is not ErrNoSession", func(t *testing.T) {
		clock := &FakeClock{}
		clock.Set(t0)
		store := NewMemoryStore(clock, 0, 0, stubStatus{err: io.ErrUnexpectedEOF})
		id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Check(ctx, id, "acct_1", "user_1")
		if err == nil {
			t.Fatal("Check() error = nil, want status checker error")
		}
		if errors.Is(err, ErrNoSession) {
			t.Fatal("status checker error must not be converted to ErrNoSession")
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("Check() error = %v, want io.ErrUnexpectedEOF", err)
		}
	})
}

func TestMemoryStoreLastSeenUpdatesAtMostOnceAMinute(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	store := NewMemoryStore(clock, 0, 0, nil)
	id, rec, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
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

func TestMemoryStoreRevokeAndRevokeAllForUser(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)

	a1, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	a2, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	b1, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_b"})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.Revoke(ctx, a1); err != nil {
		t.Fatalf("Revoke(A1) error = %v", err)
	}
	if _, err := store.Check(ctx, a1, "acct_1", "user_a"); !errors.Is(err, ErrNoSession) {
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
	if _, err := store.Check(ctx, a2, "acct_1", "user_a"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Check(A2 after sign-out-everywhere) error = %v, want ErrNoSession", err)
	}
	if _, err := store.Check(ctx, b1, "acct_1", "user_b"); err != nil {
		t.Fatalf("Check(B1 after A's sign-out-everywhere) error = %v, want nil", err)
	}
}

func TestMemoryStoreListForUserOmitsSessionIDs(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)

	id1, rec1, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	id2, rec2, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_b"}); err != nil {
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

func TestMemoryStoreFailNext(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)
	id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}

	errBoom := errors.New("boom")
	store.FailNext(errBoom)
	_, err = store.Check(ctx, id, "acct_1", "user_1")
	if !errors.Is(err, errBoom) {
		t.Fatalf("Check after FailNext error = %v, want boom", err)
	}
	if errors.Is(err, ErrNoSession) {
		t.Fatal("FailNext error must not be converted to ErrNoSession")
	}

	got, err := store.Check(ctx, id, "acct_1", "user_1")
	if err != nil {
		t.Fatalf("Check after consumed FailNext error = %v", err)
	}
	if got == nil {
		t.Fatal("Check after consumed FailNext record = nil")
	}
}

func TestMemoryStoreConcurrentCreate(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)

	const n = 20
	ids := make([]string, n)
	errCh := make(chan error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			id, rec, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
			if err != nil {
				errCh <- err
				return
			}
			if id == "" || rec == nil {
				errCh <- errors.New("empty create")
				return
			}
			ids[i] = id
			if _, err := store.Check(ctx, id, "acct_1", "user_1"); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	seen := make(map[string]struct{}, n)
	for _, id := range ids {
		if id == "" {
			t.Fatal("missing session ID from a goroutine")
		}
		if _, ok := seen[id]; ok {
			t.Fatalf("duplicate session ID %q", id)
		}
		seen[id] = struct{}{}
	}
	if len(seen) != n {
		t.Fatalf("got %d distinct IDs, want %d", len(seen), n)
	}
}
