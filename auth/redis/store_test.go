package redis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qwigo/liteframe/auth"
)

var _ auth.Store = (*Store)(nil)

var prefixSeq atomic.Uint64

func TestOpenRejectsEmptyAndBadURL(t *testing.T) {
	ctx := context.Background()
	_, err := Open(ctx, "", nil, 0, 0, nil)
	if err == nil {
		t.Fatal("Open empty URL error = nil, want error")
	}
	_, err = Open(ctx, "  ", nil, 0, 0, nil)
	if err == nil {
		t.Fatal("Open whitespace URL error = nil, want error")
	}
	if errors.Is(err, auth.ErrNoSession) {
		t.Fatal("Open empty URL must not return ErrNoSession")
	}
	if strings.Contains(err.Error(), "redis://") {
		t.Fatalf("Open error leaked a Redis URL: %v", err)
	}

	_, err = Open(ctx, "redis://%zz", nil, 0, 0, nil)
	if err == nil {
		t.Fatal("Open bad URL error = nil, want error")
	}
	if errors.Is(err, auth.ErrNoSession) {
		t.Fatal("Open bad URL must not return ErrNoSession")
	}
	if strings.Contains(strings.ToLower(err.Error()), "password") {
		t.Fatalf("Open error leaked a password: %v", err)
	}
}

func TestCreateCheckRevoke(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)

	id, rec, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if id == "" {
		t.Fatal("Create() returned empty session ID")
	}
	if rec == nil {
		t.Fatal("Create() record = nil")
	}
	if rec.AccountID != "acct_1" || rec.UserID != "user_1" {
		t.Fatalf("record IDs = %s/%s, want acct_1/user_1", rec.AccountID, rec.UserID)
	}
	if rec.PublicID == "" || rec.PublicID == id {
		t.Fatalf("PublicID = %q, want a non-empty value distinct from the session ID", rec.PublicID)
	}
	wantHash := sha256.Sum256([]byte(id))
	if rec.IDHash != wantHash {
		t.Fatal("record IDHash is not SHA-256 of the plaintext session ID")
	}

	got, err := store.Check(ctx, id, "acct_1", "user_1")
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if got == nil || got.PublicID != rec.PublicID {
		t.Fatalf("Check() = %+v, want public ID %q", got, rec.PublicID)
	}

	_, err = store.Check(ctx, id+"x", "acct_1", "user_1")
	if !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(unknown) error = %v, want ErrNoSession", err)
	}
	if strings.Contains(err.Error(), id) {
		t.Fatalf("error leaked session ID: %v", err)
	}

	_, err = store.Check(ctx, id, "acct_other", "user_1")
	if !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(other account) error = %v, want ErrNoSession", err)
	}
	_, err = store.Check(ctx, id, "acct_1", "user_other")
	if !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(other user) error = %v, want ErrNoSession", err)
	}

	if err := store.Revoke(ctx, id); err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}
	if _, err := store.Check(ctx, id, "acct_1", "user_1"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(revoked) error = %v, want ErrNoSession", err)
	}
	if err := store.Revoke(ctx, id); err != nil {
		t.Fatalf("Revoke(already-revoked) error = %v, want nil", err)
	}
}

func TestCreateKeysDoNotContainPlainSessionID(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)

	id, rec, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	hashHex := hex.EncodeToString(rec.IDHash[:])

	var keys []string
	iter := store.client.Scan(ctx, 0, store.prefix+":*", 100).Iterator()
	for iter.Next(ctx) {
		keys = append(keys, iter.Val())
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("SCAN: %v", err)
	}
	if len(keys) == 0 {
		t.Fatal("SCAN found no keys after Create")
	}
	foundSession := false
	for _, key := range keys {
		if strings.Contains(key, id) {
			t.Fatalf("key %q contains plaintext session ID", key)
		}
		if strings.HasSuffix(key, hashHex) || strings.Contains(key, ":session:"+hashHex) {
			foundSession = true
		}
	}
	if !foundSession {
		t.Fatalf("SCAN keys %v did not include hashed session key %s", keys, hashHex)
	}
}

func TestRevokeAllAndList(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)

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

	infos, err := store.ListForUser(ctx, "acct_1", "user_a")
	if err != nil {
		t.Fatalf("ListForUser() error = %v", err)
	}
	if len(infos) != 2 {
		t.Fatalf("ListForUser() len = %d, want 2", len(infos))
	}
	seen := map[string]bool{recA1.PublicID: false, recA2.PublicID: false}
	for _, info := range infos {
		if _, ok := seen[info.PublicID]; !ok {
			t.Fatalf("unexpected public ID %q", info.PublicID)
		}
		seen[info.PublicID] = true
		dump := fmt.Sprintf("%#v", info)
		for _, secret := range []string{a1, a2} {
			if secret != "" && strings.Contains(dump, secret) {
				t.Fatalf("SessionInfo %#v contains session ID", info)
			}
		}
	}

	if err := store.RevokeByPublicID(ctx, "acct_1", "user_a", recA1.PublicID); err != nil {
		t.Fatalf("RevokeByPublicID(A1) error = %v", err)
	}
	if _, err := store.Check(ctx, a1, "acct_1", "user_a"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Check(revoked A1 by public ID) error = %v, want ErrNoSession", err)
	}
	if err := store.RevokeByPublicID(ctx, "acct_1", "user_b", recA2.PublicID); err != nil {
		t.Fatalf("cross-user RevokeByPublicID error = %v", err)
	}
	if _, err := store.Check(ctx, a2, "acct_1", "user_a"); err != nil {
		t.Fatalf("A2 revoked by user_b public ID: %v", err)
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

func TestListOmitsExpired(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &auth.FakeClock{}
	clock.Set(t0)
	store := openTestStore(t, clock, time.Hour, 12*time.Hour, nil)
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

func TestCreateRejectsEmptyIDs(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)
	id, rec, err := store.Create(ctx, auth.CreateSession{AccountID: "", UserID: "user_1"})
	if err == nil || errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("Create empty account error = %v, want a distinct error", err)
	}
	if id != "" || rec != nil {
		t.Fatalf("Create empty IDs returned id=%q rec=%v", id, rec)
	}
}

func redisURLOrSkip(t *testing.T) string {
	t.Helper()
	raw := os.Getenv("LITEFRAME_REDIS_URL")
	if raw == "" {
		t.Skip("LITEFRAME_REDIS_URL is unset; skipping Redis tests (set in CI; not testing.Short)")
	}
	return raw
}

func uniquePrefix(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("lf_%d", prefixSeq.Add(1))
}

func openTestStore(t *testing.T, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) *Store {
	t.Helper()
	prefix := uniquePrefix(t)
	return openOnPrefix(t, prefix, clk, idle, absolute, status)
}

func openOnPrefix(t *testing.T, prefix string, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) *Store {
	t.Helper()
	store, err := open(context.Background(), redisURLOrSkip(t), prefix, clk, idle, absolute, status)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		cleanupPrefix(t, store)
		store.Close()
	})
	return store
}

func cleanupPrefix(t *testing.T, store *Store) {
	t.Helper()
	if store == nil || store.client == nil {
		return
	}
	ctx := context.Background()
	var cursor uint64
	for {
		keys, next, err := store.client.Scan(ctx, cursor, store.prefix+":*", 100).Result()
		if err != nil {
			return
		}
		if len(keys) > 0 {
			_ = store.client.Del(ctx, keys...).Err()
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
}
