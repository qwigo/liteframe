package redis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qwigo/liteframe/auth"
	"github.com/qwigo/liteframe/auth/storetest"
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

func TestCompareRotationPendingPromoteRace(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &auth.FakeClock{}
	clock.Set(t0)
	prefix := uniquePrefix(t)
	store := openOnPrefix(t, prefix, clock, 0, 0, nil)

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

	a := openOnPrefix(t, prefix, clock, 0, 0, nil)
	b := openOnPrefix(t, prefix, clock, 0, 0, nil)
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
	prefix := uniquePrefix(t)
	store := openOnPrefix(t, prefix, clock, 0, 0, nil)
	plain, _, err := store.Create(ctx, auth.CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := store.AddChallenge(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}

	a := openOnPrefix(t, prefix, clock, 0, 0, nil)
	b := openOnPrefix(t, prefix, clock, 0, 0, nil)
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
	if id == got.PublicID {
		t.Fatal("device identifier must be distinct from PublicID")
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

func TestStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) auth.Store {
		t.Helper()
		return openTestStore(t, clk, idle, absolute, status)
	})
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
		t.Fatal("closed client must not be converted to ErrNoSession")
	}
}

func TestUserKeyColonPairsDoNotCollide(t *testing.T) {
	s := &Store{prefix: "lf"}
	pairs := [][2]string{
		{"a:b", "c"},
		{"a", "b:c"},
		{"ab", "c"},
		{"a", "bc"},
		{"a:b:c", "d"},
		{"a", "b:c:d"},
	}
	seen := make(map[string][2]string)
	for _, p := range pairs {
		k := s.userKey(p[0], p[1])
		if prev, ok := seen[k]; ok {
			t.Fatalf("userKey(%q, %q) = userKey(%q, %q) = %q", p[0], p[1], prev[0], prev[1], k)
		}
		seen[k] = p
	}
}

func TestRevokeAllForUserColonIDsDoNotCollide(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)
	plainA, _, err := store.Create(ctx, auth.CreateSession{AccountID: "a:b", UserID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	plainB, _, err := store.Create(ctx, auth.CreateSession{AccountID: "a", UserID: "b:c"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeAllForUser(ctx, "a:b", "c"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Check(ctx, plainA, "a:b", "c"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("A still live: %v", err)
	}
	if _, err := store.Check(ctx, plainB, "a", "b:c"); err != nil {
		t.Fatalf("B revoked via colon-colliding user index: %v", err)
	}
}

func TestRevokeAllForUserRevokesLegacyPlainIndex(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)
	acct, user := "legacy-acct", "legacy-user"
	plain, _, err := store.Create(ctx, auth.CreateSession{AccountID: acct, UserID: user})
	if err != nil {
		t.Fatal(err)
	}
	hashHex := sha256Hex(plain)
	hexKey := store.userKey(acct, user)
	legacyKey := store.legacyUserKey(acct, user)
	if n, err := store.client.SRem(ctx, hexKey, hashHex).Result(); err != nil || n != 1 {
		t.Fatalf("move off hex index: n=%d err=%v", n, err)
	}
	if err := store.client.SAdd(ctx, legacyKey, hashHex).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeAllForUser(ctx, acct, user); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Check(ctx, plain, acct, user); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("legacy-indexed session still live after RevokeAllForUser: %v", err)
	}
	if n, err := store.client.Exists(ctx, legacyKey).Result(); err != nil || n != 0 {
		t.Fatalf("legacy index key still present: n=%d err=%v", n, err)
	}
}

func TestRevokeAllLegacyIndexDoesNotCrossRevokeColonPair(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)
	plainA, _, err := store.Create(ctx, auth.CreateSession{AccountID: "a:b", UserID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	plainB, _, err := store.Create(ctx, auth.CreateSession{AccountID: "a", UserID: "b:c"})
	if err != nil {
		t.Fatal(err)
	}
	hashA, hashB := sha256Hex(plainA), sha256Hex(plainB)
	if err := store.client.SRem(ctx, store.userKey("a:b", "c"), hashA).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.client.SRem(ctx, store.userKey("a", "b:c"), hashB).Err(); err != nil {
		t.Fatal(err)
	}
	legacy := store.legacyUserKey("a:b", "c")
	if store.legacyUserKey("a", "b:c") != legacy {
		t.Fatal("expected colliding legacy keys for colon-split ids")
	}
	if err := store.client.SAdd(ctx, legacy, hashA, hashB).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeAllForUser(ctx, "a:b", "c"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Check(ctx, plainA, "a:b", "c"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("A still live: %v", err)
	}
	if _, err := store.Check(ctx, plainB, "a", "b:c"); err != nil {
		t.Fatalf("B revoked via colliding legacy index: %v", err)
	}
}

func TestRevokeRemovesHexUserIndexMember(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)
	acct, user := "srem-acct", "srem-user"
	plain, _, err := store.Create(ctx, auth.CreateSession{AccountID: acct, UserID: user})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(ctx, plain); err != nil {
		t.Fatal(err)
	}
	hashHex := sha256Hex(plain)
	ok, err := store.client.SIsMember(ctx, store.userKey(acct, user), hashHex).Result()
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("Revoke left the session hash in the hex user index")
	}
}

func TestRevokeByPublicIDRemovesHexUserIndexMember(t *testing.T) {
	ctx := context.Background()
	clock := &auth.FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := openTestStore(t, clock, 0, 0, nil)
	acct, user := "pub-acct", "pub-user"
	plain, rec, err := store.Create(ctx, auth.CreateSession{AccountID: acct, UserID: user})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeByPublicID(ctx, acct, user, rec.PublicID); err != nil {
		t.Fatal(err)
	}
	hashHex := sha256Hex(plain)
	ok, err := store.client.SIsMember(ctx, store.userKey(acct, user), hashHex).Result()
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("RevokeByPublicID left the session hash in the hex user index")
	}
}

func sha256Hex(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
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
