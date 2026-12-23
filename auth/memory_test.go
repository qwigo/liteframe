package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMemoryStoreStoresSHA256HashNotPlainID(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)

	id, rec, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	wantHash := sha256.Sum256([]byte(id))
	if rec.IDHash != wantHash {
		t.Fatal("record IDHash is not SHA-256 of the plaintext session ID")
	}
	if !store.debugHasPlain(id) {
		t.Fatal("store does not look up the session by SHA-256 of the plaintext ID")
	}
	if store.debugHasPlain(id + "x") {
		t.Fatal("store reported a hash for an unknown plaintext ID")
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

func TestMemoryStoreCreateRejectsEmptyIDs(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)
	_, _, err := store.Create(ctx, CreateSession{AccountID: "", UserID: "user_1"})
	if err == nil || errors.Is(err, ErrNoSession) {
		t.Fatalf("Create empty account error = %v, want a distinct error", err)
	}
	if strings.Contains(err.Error(), "user_1") {
		t.Fatalf("error leaked an identifier: %v", err)
	}
}

func TestMemoryStoreNegativeTimeoutsUseDefaults(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, -time.Second, -time.Hour, nil)
	id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	if _, err := store.Check(ctx, id, "acct_1", "user_1"); err != nil {
		t.Fatalf("negative timeouts must not expire immediately: %v", err)
	}
}

type statusFunc func(ctx context.Context, accountID, userID string) (bool, error)

func (f statusFunc) Disabled(ctx context.Context, accountID, userID string) (bool, error) {
	return f(ctx, accountID, userID)
}

func TestMemoryStoreDisabledDoesNotHoldLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	var store *MemoryStore
	store = NewMemoryStore(clock, 0, 0, statusFunc(func(ctx context.Context, accountID, userID string) (bool, error) {
		_, err := store.ListForUser(ctx, accountID, userID)
		return false, err
	}))
	id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Check(ctx, id, "acct_1", "user_1"); err != nil {
		t.Fatalf("re-entrant Disabled deadlocked or failed: %v", err)
	}
}

func TestMemoryStoreFailNextOmitsSessionID(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)
	id, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	store.FailNext(errors.New("disk full"))
	_, err = store.Check(ctx, id, "acct_1", "user_1")
	if err == nil {
		t.Fatal("Check after FailNext error = nil")
	}
	if strings.Contains(err.Error(), id) {
		t.Fatalf("error leaked session ID: %v", err)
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
