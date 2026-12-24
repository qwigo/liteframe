//go:build review

package review

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qwigo/liteframe/auth"
	"github.com/qwigo/liteframe/auth/postgres"
	lfredis "github.com/qwigo/liteframe/auth/redis"
)

const (
	testIssuer = "https://liteframe.example"
	testHost   = "example.test"
)

type mapVerifier map[string]struct{ accountID, userID, password string }

func (m mapVerifier) Verify(ctx context.Context, email, password string) (string, string, error) {
	u, ok := m[strings.ToLower(strings.TrimSpace(email))]
	if !ok || u.password != password {
		auth.DummyCompare(password)
		return "", "", auth.ErrInvalidCredentials
	}
	return u.accountID, u.userID, nil
}

type countingVerifier struct {
	accountID, userID string
	calls             atomic.Int32
}

func (c *countingVerifier) Verify(ctx context.Context, email, password string) (string, string, error) {
	c.calls.Add(1)
	auth.DummyCompare(password)
	return "", "", auth.ErrInvalidCredentials
}

func highVarietyKey(t *testing.T) (raw []byte, encoded string) {
	t.Helper()
	raw = make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	seen := map[byte]struct{}{}
	for _, b := range raw {
		seen[b] = struct{}{}
	}
	if len(seen) < 16 {
		for i := range raw {
			raw[i] = byte(i)
		}
	}
	return raw, base64.StdEncoding.EncodeToString(raw)
}

func newClock(t *testing.T) *auth.FakeClock {
	t.Helper()
	c := &auth.FakeClock{}
	c.Set(time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC))
	return c
}

func newAuth(t *testing.T, clock *auth.FakeClock, store auth.Store) (*auth.Authenticator, []byte) {
	t.Helper()
	if clock == nil {
		clock = newClock(t)
	}
	raw, encoded := highVarietyKey(t)
	svc, err := auth.NewTokenService(auth.Config{
		Issuer:    testIssuer,
		Keys:      map[string]string{"k1": encoded},
		ActiveKID: "k1",
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if store == nil {
		store = auth.NewMemoryStore(clock, 0, 0, nil)
	}
	return &auth.Authenticator{
		Tokens:  svc,
		Store:   store,
		Limiter: auth.NewMemoryLimiter(clock, 0),
	}, raw
}

func loginForm(email, password, next string) *http.Request {
	form := url.Values{}
	form.Set("email", email)
	form.Set("password", password)
	form.Set("next", next)
	req := httptest.NewRequest(http.MethodPost, "https://"+testHost+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Host = testHost
	req.RemoteAddr = "192.0.2.1:1234"
	return req
}

func issueSession(t *testing.T, a *auth.Authenticator, accountID, userID string) (plain, token string, rec *auth.Session) {
	t.Helper()
	plain, rec, err := a.Store.Create(context.Background(), auth.CreateSession{AccountID: accountID, UserID: userID})
	if err != nil {
		t.Fatal(err)
	}
	token, err = a.Tokens.Sign(auth.TokenTypeSession, auth.Claims{
		AccountID:  rec.AccountID,
		UserID:     rec.UserID,
		SessionID:  plain,
		RotationID: rec.Rotation.CurrentID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return plain, token, rec
}

func getWithSession(t *testing.T, h http.Handler, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/secret", nil)
	req.Host = testHost
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func protectedOK(a *auth.Authenticator) http.Handler {
	return a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

func compactJWT(t *testing.T, key []byte, alg string, header, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(hb) + "." + enc.EncodeToString(cb)
	var sig []byte
	switch alg {
	case "HS256":
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(signing))
		sig = mac.Sum(nil)
	case "none", "":
		sig = nil
	default:
		t.Fatalf("unsupported alg %q", alg)
	}
	return signing + "." + enc.EncodeToString(sig)
}

func sessionClaims(now time.Time, extra map[string]any) map[string]any {
	c := map[string]any{
		"aud": "acct_1",
		"sub": "user_1",
		"sid": "sess_1",
		"rid": "rid_1",
		"iss": testIssuer,
		"iat": now.Unix(),
		"exp": now.Add(12 * time.Hour).Unix(),
	}
	for k, v := range extra {
		if v == nil {
			delete(c, k)
			continue
		}
		c[k] = v
	}
	return c
}

func cookieValue(rec *httptest.ResponseRecorder, name string) (string, bool) {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.Value != "" && c.MaxAge >= 0 {
			return c.Value, true
		}
	}
	return "", false
}

func readBody(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	b, err := io.ReadAll(rec.Result().Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func postgresDSN() string {
	return strings.TrimSpace(getenvDefault("LITEFRAME_POSTGRES_DSN", ""))
}

func redisURL() string {
	return strings.TrimSpace(getenvDefault("LITEFRAME_REDIS_URL", ""))
}

func getenvDefault(k, def string) string {
	v := strings.TrimSpace(osGetenv(k))
	if v == "" {
		return def
	}
	return v
}

func openPostgres(t *testing.T, clock *auth.FakeClock) auth.Store {
	t.Helper()
	dsn := postgresDSN()
	if dsn == "" {
		t.Skip("LITEFRAME_POSTGRES_DSN unset")
	}
	ctx := context.Background()
	st, err := postgres.Open(ctx, dsn, clock, 0, 0, nil)
	if err != nil {
		t.Fatalf("postgres.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.ApplySchema(ctx); err != nil {
		t.Fatalf("ApplySchema: %v", err)
	}
	return st
}

func openRedis(t *testing.T, clock *auth.FakeClock) auth.Store {
	t.Helper()
	u := redisURL()
	if u == "" {
		t.Skip("LITEFRAME_REDIS_URL unset")
	}
	st, err := lfredis.Open(context.Background(), u, clock, 0, 0, nil)
	if err != nil {
		t.Fatalf("redis.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}
