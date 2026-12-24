package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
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
