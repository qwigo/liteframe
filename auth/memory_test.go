package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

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
