package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/qwigo/liteframe/auth"
)

var _ auth.Store = (*Store)(nil)

func TestOpenRejectsEmptyAndBadDSN(t *testing.T) {
	ctx := context.Background()
	_, err := Open(ctx, "", nil, 0, 0, nil)
	if err == nil {
		t.Fatal("Open empty DSN error = nil, want error")
	}
	if errors.Is(err, auth.ErrNoSession) {
		t.Fatal("Open empty DSN must not return ErrNoSession")
	}
	if strings.Contains(err.Error(), "postgres://") {
		t.Fatalf("Open error leaked a DSN: %v", err)
	}

	_, err = Open(ctx, "postgres://%zz", nil, 0, 0, nil)
	if err == nil {
		t.Fatal("Open bad DSN error = nil, want error")
	}
	if errors.Is(err, auth.ErrNoSession) {
		t.Fatal("Open bad DSN must not return ErrNoSession")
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

	var stored []byte
	if err := store.pool.QueryRow(ctx, `SELECT id_hash FROM sessions WHERE public_id = $1`, rec.PublicID).Scan(&stored); err != nil {
		t.Fatalf("lookup stored hash: %v", err)
	}
	if string(stored) == id {
		t.Fatal("store persisted the plaintext session ID")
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

type stubStatus struct {
	disabled bool
	err      error
}

func (s stubStatus) Disabled(ctx context.Context, accountID, userID string) (bool, error) {
	return s.disabled, s.err
}

func TestCheckTimeoutsLastSeenDisabled(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	t.Run("idle timeout", func(t *testing.T) {
		clock := &auth.FakeClock{}
		clock.Set(t0)
		store := openTestStore(t, clock, time.Hour, 12*time.Hour, nil)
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
		store := openTestStore(t, clock, 24*time.Hour, 12*time.Hour, nil)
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
		store := openTestStore(t, clock, 0, 0, stubStatus{disabled: true})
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
		boom := errors.New("status boom")
		store := openTestStore(t, clock, 0, 0, stubStatus{err: boom})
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
		if !errors.Is(err, boom) {
			t.Fatalf("Check() error = %v, want status boom", err)
		}
	})
}

func TestLastSeenThrottle(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &auth.FakeClock{}
	clock.Set(t0)
	store := openTestStore(t, clock, 0, 0, nil)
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

func openTestStore(t *testing.T, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) *Store {
	t.Helper()
	dsn := dsnOrSkip(t)
	ctx := context.Background()
	schema := uniqueSchema(t)

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("connect failed")
	}
	ident := pgx.Identifier{schema}.Sanitize()
	_, err = conn.Exec(ctx, "CREATE SCHEMA "+ident)
	if err != nil {
		_ = conn.Close(ctx)
		t.Fatalf("CREATE SCHEMA: %v", err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+ident+" CASCADE")
		_ = conn.Close(context.Background())
	})

	store, err := open(ctx, dsn, schema, clk, idle, absolute, status)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := store.ApplySchema(ctx); err != nil {
		store.Close()
		t.Fatalf("ApplySchema: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}
