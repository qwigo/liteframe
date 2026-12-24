package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/qwigo/liteframe/auth"
	"github.com/qwigo/liteframe/auth/storetest"
)

var _ auth.Store = (*Store)(nil)

func TestOpenRejectsEmptyAndBadDSN(t *testing.T) {
	ctx := context.Background()
	_, err := Open(ctx, "", nil, 0, 0, nil)
	if err == nil {
		t.Fatal("Open empty DSN error = nil, want error")
	}
	_, err = Open(ctx, "  ", nil, 0, 0, nil)
	if err == nil {
		t.Fatal("Open whitespace DSN error = nil, want error")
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

func TestStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) auth.Store {
		t.Helper()
		return openTestStore(t, clk, idle, absolute, status)
	})
}

func TestCompareRotationPendingPromoteRace(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &auth.FakeClock{}
	clock.Set(t0)
	schema := createTestSchema(t)
	store := openOnSchema(t, schema, clock, 0, 0, nil)

	plain, rec, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	oldCurrent := rec.Rotation.CurrentID
	clock.Advance(auth.RotationInterval)
	issued, err := store.CompareRotation(ctx, plain, oldCurrent)
	if err != nil {
		t.Fatal(err)
	}
	if !issued.IssuePendingToken || issued.PendingRID == "" {
		t.Fatalf("pending not issued: %+v", issued)
	}
	pending := issued.PendingRID

	a := openOnSchema(t, schema, clock, 0, 0, nil)
	b := openOnSchema(t, schema, clock, 0, 0, nil)
	var wg sync.WaitGroup
	wg.Add(2)
	type result struct {
		out auth.RotationOutcome
		err error
	}
	ch := make(chan result, 2)
	for _, s := range []*Store{a, b} {
		s := s
		go func() {
			defer wg.Done()
			out, err := s.CompareRotation(ctx, plain, pending)
			ch <- result{out: out, err: err}
		}()
	}
	wg.Wait()
	close(ch)

	var accepted int
	for r := range ch {
		if r.err != nil {
			t.Fatalf("CompareRotation race error = %v", r.err)
		}
		if r.out.Status == auth.RotationAccepted {
			accepted++
		}
	}
	if accepted < 1 {
		t.Fatal("expected at least one accepted promote")
	}

	got, err := store.Check(ctx, plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.CurrentID != pending {
		t.Fatalf("CurrentID = %q, want pending %q", got.Rotation.CurrentID, pending)
	}
	if got.Rotation.PendingID != "" {
		t.Fatalf("PendingID = %q, want empty", got.Rotation.PendingID)
	}
	if got.Rotation.PreviousID != oldCurrent {
		t.Fatalf("PreviousID = %q, want old current %q (double promote?)", got.Rotation.PreviousID, oldCurrent)
	}
}

func TestConsumeChallengeRace(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	schema := createTestSchema(t)
	store := openOnSchema(t, schema, clock, 0, 0, nil)
	plain, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := store.AddChallenge(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}

	a := openOnSchema(t, schema, clock, 0, 0, nil)
	b := openOnSchema(t, schema, clock, 0, 0, nil)
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	for _, s := range []*Store{a, b} {
		s := s
		go func() {
			defer wg.Done()
			errs <- s.ConsumeChallenge(ctx, plain, challenge)
		}()
	}
	wg.Wait()
	close(errs)

	var ok, fail int
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, auth.ErrChallengeInvalid):
			fail++
		default:
			t.Fatalf("ConsumeChallenge race error = %v", err)
		}
	}
	if ok != 1 || fail != 1 {
		t.Fatalf("consume race ok=%d fail=%d, want 1 success and 1 ErrChallengeInvalid", ok, fail)
	}
}

func TestBindDeviceRefusesReplace(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)
	plain, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	key1 := []byte{1, 2, 3, 4}
	id, err := store.BindDevice(ctx, plain, key1)
	if err != nil {
		t.Fatalf("first BindDevice error = %v", err)
	}
	if id == "" || id == plain {
		t.Fatalf("identifier = %q, want a distinct non-empty value", id)
	}
	_, err = store.BindDevice(ctx, plain, []byte{9, 9, 9})
	if !errors.Is(err, auth.ErrDeviceKeyPresent) {
		t.Fatalf("second BindDevice error = %v, want ErrDeviceKeyPresent", err)
	}
	got, err := store.Check(ctx, plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Device.PublicKey) != string(key1) {
		t.Fatalf("stored key replaced: %v", got.Device.PublicKey)
	}
	if got.Device.Identifier != id {
		t.Fatalf("identifier changed: %q vs %q", got.Device.Identifier, id)
	}
}

func TestCheckFailClosed(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)
	id, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = store.Check(canceled, id, "acct_1", "user_1")
	if err == nil {
		t.Fatal("Check(canceled) error = nil, want context error")
	}
	if errors.Is(err, auth.ErrNoSession) {
		t.Fatal("canceled context must not be converted to ErrNoSession")
	}

	store.Close()
	_, err = store.Check(ctx, id, "acct_1", "user_1")
	if err == nil {
		t.Fatal("Check after Close() error = nil, want a store error")
	}
	if errors.Is(err, auth.ErrNoSession) {
		t.Fatal("closed pool must not be converted to ErrNoSession")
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
	schema := createTestSchema(t)
	return openOnSchema(t, schema, clk, idle, absolute, status)
}

func createTestSchema(t *testing.T) string {
	t.Helper()
	dsn := dsnOrSkip(t)
	schema := uniqueSchema(t)
	ctx := context.Background()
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
	if _, err := conn.Exec(ctx, "SET search_path TO "+ident); err != nil {
		_ = conn.Close(ctx)
		t.Fatalf("SET search_path: %v", err)
	}
	if _, err := conn.Exec(ctx, schemaSQL); err != nil {
		_ = conn.Close(ctx)
		t.Fatalf("apply schema.sql: %v", err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+ident+" CASCADE")
		_ = conn.Close(context.Background())
	})
	return schema
}

func openOnSchema(t *testing.T, schema string, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) *Store {
	t.Helper()
	store, err := open(context.Background(), dsnOrSkip(t), schema, clk, idle, absolute, status)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}
