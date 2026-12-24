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

func TestAttempt_RedisLegacyColonPairNotCrossRevoked(t *testing.T) {
	clock := newClock(t)
	st := openRedis(t, clock)
	ctx := context.Background()
	suf := randHex(4)
	acctA, userA := "review-"+suf+"-x:y", "z"
	acctB, userB := "review-"+suf+"-x", "y:z"
	t.Cleanup(func() {
		_ = st.RevokeAllForUser(ctx, acctA, userA)
		_ = st.RevokeAllForUser(ctx, acctB, userB)
	})
	plainA, _, err := st.Create(ctx, auth.CreateSession{AccountID: acctA, UserID: userA})
	if err != nil {
		t.Fatal(err)
	}
	plainB, _, err := st.Create(ctx, auth.CreateSession{AccountID: acctB, UserID: userB})
	if err != nil {
		t.Fatal(err)
	}
	rdb := openRedisClient(t)
	hashA, hashB := sessionHashHex(plainA), sessionHashHex(plainB)
	hexA := redisPrefix + ":user:" + hex.EncodeToString([]byte(acctA)) + ":" + hex.EncodeToString([]byte(userA))
	hexB := redisPrefix + ":user:" + hex.EncodeToString([]byte(acctB)) + ":" + hex.EncodeToString([]byte(userB))
	legacyA := redisPrefix + ":user:" + acctA + ":" + userA
	legacyB := redisPrefix + ":user:" + acctB + ":" + userB
	if legacyA != legacyB {
		t.Fatalf("expected colliding legacy keys, got %q vs %q", legacyA, legacyB)
	}
	if err := rdb.SRem(ctx, hexA, hashA).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.SRem(ctx, hexB, hashB).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.SAdd(ctx, legacyA, hashA, hashB).Err(); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeAllForUser(ctx, acctA, userA); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Check(ctx, plainA, acctA, userA); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("A still live after RevokeAll: %v", err)
	}
	if _, err := st.Check(ctx, plainB, acctB, userB); err != nil {
		t.Fatalf("B revoked via colliding legacy index: %v", err)
	}
	infos, err := st.ListForUser(ctx, acctB, userB)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 1 {
		t.Fatalf("ListForUser B after RevokeAll A: %d, want 1", len(infos))
	}
}

func TestAttempt_HijackAppliesPinnedCSP(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src *")
		h, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("expected Hijacker")
		}
		_, _, _ = h.Hijack()
		if got := w.Header().Get("Content-Security-Policy"); got != auth.ContentSecurityPolicy {
			t.Fatalf("CSP after Hijack = %q, want pinned policy", got)
		}
		for name, want := range map[string]string{
			"X-Content-Type-Options":       "nosniff",
			"Referrer-Policy":              "same-origin",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
		} {
			if got := w.Header().Get(name); got != want {
				t.Fatalf("%s after Hijack = %q, want %q", name, got, want)
			}
		}
	})
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/", nil)
	auth.SecurityHeaders(inner).ServeHTTP(hijackRecorder{ResponseWriter: httptest.NewRecorder()}, req)
}

func TestAttempt_FlushAppliesPinnedCSP(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src *")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		} else {
			t.Fatal("expected Flusher")
		}
		if got := w.Header().Get("Content-Security-Policy"); got != auth.ContentSecurityPolicy {
			t.Fatalf("CSP after Flush = %q, want pinned policy", got)
		}
	})
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/", nil)
	auth.SecurityHeaders(inner).ServeHTTP(httptest.NewRecorder(), req)
}

func TestAttempt_HexIndexNotWipedByCollidingLegacyPrincipal(t *testing.T) {
	clock := newClock(t)
	st := openRedis(t, clock)
	ctx := context.Background()
	acctB, userB := "review-hx-a-"+randHex(4), "review-hx-b"
	t.Cleanup(func() {
		_ = st.RevokeAllForUser(ctx, hex.EncodeToString([]byte(acctB)), hex.EncodeToString([]byte(userB)))
		_ = st.RevokeAllForUser(ctx, acctB, userB)
	})
	acctA := hex.EncodeToString([]byte(acctB))
	userA := hex.EncodeToString([]byte(userB))
	plainB, _, err := st.Create(ctx, auth.CreateSession{AccountID: acctB, UserID: userB})
	if err != nil {
		t.Fatal(err)
	}
	plainA, _, err := st.Create(ctx, auth.CreateSession{AccountID: acctA, UserID: userA})
	if err != nil {
		t.Fatal(err)
	}
	hexB := redisPrefix + ":user:" + hex.EncodeToString([]byte(acctB)) + ":" + hex.EncodeToString([]byte(userB))
	legacyA := redisPrefix + ":user:" + acctA + ":" + userA
	if hexB != legacyA {
		t.Fatalf("expected hex(B) to equal legacy(A), got %q vs %q", hexB, legacyA)
	}
	if err := st.RevokeAllForUser(ctx, acctA, userA); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Check(ctx, plainA, acctA, userA); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("A still live after RevokeAll: %v", err)
	}
	if _, err := st.Check(ctx, plainB, acctB, userB); err != nil {
		t.Fatalf("B revoked because hex user index aliases another principal's legacy key: %v", err)
	}
	infos, err := st.ListForUser(ctx, acctB, userB)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 1 {
		t.Fatalf("ListForUser B after RevokeAll A: %d, want 1", len(infos))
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
