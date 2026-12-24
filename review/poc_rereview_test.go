//go:build review

package review

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/qwigo/liteframe/auth"
	goredis "github.com/redis/go-redis/v9"
)

const redisPrefix = "liteframe"

func TestFinding_RedisRevokeAllMissesLegacyPlainUserKey(t *testing.T) {
	clock := newClock(t)
	st := openRedis(t, clock)
	ctx := context.Background()
	acct, user := "review-legacy-acct", "review-legacy-user"
	plain, _, err := st.Create(ctx, auth.CreateSession{AccountID: acct, UserID: user})
	if err != nil {
		t.Fatal(err)
	}
	hashHex := sessionHashHex(plain)
	hexKey := redisPrefix + ":user:" + hex.EncodeToString([]byte(acct)) + ":" + hex.EncodeToString([]byte(user))
	legacyKey := redisPrefix + ":user:" + acct + ":" + user

	rdb := openRedisClient(t)
	if n, err := rdb.SRem(ctx, hexKey, hashHex).Result(); err != nil || n != 1 {
		t.Fatalf("move off hex index: n=%d err=%v", n, err)
	}
	if err := rdb.SAdd(ctx, legacyKey, hashHex).Err(); err != nil {
		t.Fatal(err)
	}

	if err := st.RevokeAllForUser(ctx, acct, user); err != nil {
		t.Fatal(err)
	}
	_, err = st.Check(ctx, plain, acct, user)
	if errors.Is(err, auth.ErrNoSession) {
		t.Fatal("legacy plaintext user index was consulted; this finding is gone")
	}
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	t.Fatalf("FINDING: RevokeAllForUser missed a session indexed only under the pre-hex user key %q", legacyKey)
}

func TestFinding_RedisRevokeLeavesHexUserIndex(t *testing.T) {
	clock := newClock(t)
	st := openRedis(t, clock)
	ctx := context.Background()
	acct, user := "review-srem-acct", "review-srem-user"
	plain, _, err := st.Create(ctx, auth.CreateSession{AccountID: acct, UserID: user})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Revoke(ctx, plain); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Check(ctx, plain, acct, user); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("session blob still live after Revoke: %v", err)
	}
	hashHex := sessionHashHex(plain)
	hexKey := redisPrefix + ":user:" + hex.EncodeToString([]byte(acct)) + ":" + hex.EncodeToString([]byte(user))
	n, err := openRedisClient(t).SIsMember(ctx, hexKey, hashHex).Result()
	if err != nil {
		t.Fatal(err)
	}
	if !n {
		return
	}
	t.Fatalf("FINDING: Store.Revoke deleted the session blob but left hash %s in hex user index %s (Lua SREM still uses plaintext account:user)", hashHex, hexKey)
}

func TestAttempt_SuccessfulLoginsReleaseLimiter(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	a.Verifier = mapVerifier{"ok@example.test": {accountID: "acct_1", userID: "user_1", password: "pw"}}
	for i := 0; i < auth.AccountFailureLimit+2; i++ {
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, loginForm("ok@example.test", "pw", "/"))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("success %d status = %d, want 303", i+1, rec.Code)
		}
	}
}

func TestFinding_SecurityHeadersHidesHijacker(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Hijacker); ok {
			t.Fatal("Hijacker forwarded; this finding is gone")
		}
		t.Fatal("FINDING: SecurityHeaders pinnedHeaderWriter does not implement http.Hijacker")
	})
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/", nil)
	auth.SecurityHeaders(inner).ServeHTTP(hijackRecorder{ResponseWriter: httptest.NewRecorder()}, req)
}

type hijackRecorder struct {
	http.ResponseWriter
}

func (h hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, errors.New("review hijack stub")
}

func sessionHashHex(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

func openRedisClient(t *testing.T) *goredis.Client {
	t.Helper()
	u := redisURL()
	if u == "" {
		t.Skip("LITEFRAME_REDIS_URL unset")
	}
	opt, err := goredis.ParseURL(u)
	if err != nil {
		t.Fatal(err)
	}
	c := goredis.NewClient(opt)
	t.Cleanup(func() { _ = c.Close() })
	return c
}
