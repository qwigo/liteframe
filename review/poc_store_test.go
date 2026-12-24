//go:build review

package review

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/qwigo/liteframe/auth"
)

func TestAttempt_PostgresAndRedisBackends(t *testing.T) {
	clock := newClock(t)
	stores := []struct {
		name string
		open func(t *testing.T) auth.Store
	}{
		{"memory", func(t *testing.T) auth.Store { return auth.NewMemoryStore(clock, 0, 0, nil) }},
		{"postgres", func(t *testing.T) auth.Store { return openPostgres(t, clock) }},
		{"redis", func(t *testing.T) auth.Store { return openRedis(t, clock) }},
	}
	for _, tc := range stores {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.open(t)
			a, _ := newAuth(t, clock, st)
			suffix := tc.name + "-" + randHex(4)
			acct, user := "acct_"+suffix, "user_"+suffix
			plain, token, _ := issueSession(t, a, acct, user)
			if _, err := st.Check(context.Background(), plain, acct, user); err != nil {
				t.Fatalf("Check: %v", err)
			}
			rec := getWithSession(t, protectedOK(a), token)
			if rec.Code != httpStatusOK {
				t.Fatalf("RequireLogin status = %d", rec.Code)
			}
			if err := st.Revoke(context.Background(), plain); err != nil {
				t.Fatal(err)
			}
			if _, err := st.Check(context.Background(), plain, acct, user); !errors.Is(err, auth.ErrNoSession) {
				t.Fatalf("after Revoke Check err = %v", err)
			}
		})
	}
}

func TestFinding_RedisUserKeyColonCollision(t *testing.T) {
	clock := newClock(t)
	st := openRedis(t, clock)
	ctx := context.Background()
	plainA, _, err := st.Create(ctx, auth.CreateSession{AccountID: "review-col-a:b", UserID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	plainB, _, err := st.Create(ctx, auth.CreateSession{AccountID: "review-col-a", UserID: "b:c"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeAllForUser(ctx, "review-col-a:b", "c"); err != nil {
		t.Fatal(err)
	}
	_, errA := st.Check(ctx, plainA, "review-col-a:b", "c")
	_, errB := st.Check(ctx, plainB, "review-col-a", "b:c")
	if !errors.Is(errA, auth.ErrNoSession) {
		t.Fatalf("A should be revoked, err=%v", errA)
	}
	if errors.Is(errB, auth.ErrNoSession) {
		t.Fatalf("FINDING: Redis RevokeAllForUser(acct=review-col-a:b, user=c) also deleted acct=review-col-a user=b:c because userKey concatenates with ':'")
	}
	// If B survived, the collision is not on RevokeAll — still fail if List is mixed.
	listB, err := st.ListForUser(ctx, "review-col-a", "b:c")
	if err != nil {
		t.Fatal(err)
	}
	listA, err := st.ListForUser(ctx, "review-col-a:b", "c")
	if err != nil {
		t.Fatal(err)
	}
	if len(listB) == 0 || len(listA) != 0 {
		t.Fatalf("FINDING: Redis index collision: listA=%d listB=%d after RevokeAll A", len(listA), len(listB))
	}
}

func TestAttempt_PostgresNoColonCollision(t *testing.T) {
	clock := newClock(t)
	st := openPostgres(t, clock)
	ctx := context.Background()
	plainA, _, err := st.Create(ctx, auth.CreateSession{AccountID: "review-pg-a:b", UserID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	plainB, _, err := st.Create(ctx, auth.CreateSession{AccountID: "review-pg-a", UserID: "b:c"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeAllForUser(ctx, "review-pg-a:b", "c"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Check(ctx, plainA, "review-pg-a:b", "c"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("A still live: %v", err)
	}
	if _, err := st.Check(ctx, plainB, "review-pg-a", "b:c"); err != nil {
		t.Fatalf("Postgres Check B after RevokeAll A: %v", err)
	}
}

const httpStatusOK = 200

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
