package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testAuthDBSC(t *testing.T, clock *FakeClock) (*Authenticator, *MemoryStore) {
	t.Helper()
	if clock == nil {
		clock = &FakeClock{}
		clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	}
	store := NewMemoryStore(clock, 0, 0, nil)
	cfg := validConfig(t)
	cfg.Clock = clock
	cfg.DBSC = true
	svc, err := NewTokenService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &Authenticator{
		Tokens:  svc,
		Store:   store,
		Limiter: NewMemoryLimiter(clock, 0),
	}, store
}

func parseRegistrationChallenge(t *testing.T, header string) string {
	t.Helper()
	const prefix = `(ES256);path="/auth/dbsc/register";challenge="`
	if !strings.HasPrefix(header, prefix) || !strings.HasSuffix(header, `"`) {
		t.Fatalf("Secure-Session-Registration = %q, want %s<challenge>\"", header, prefix)
	}
	ch := strings.TrimSuffix(strings.TrimPrefix(header, prefix), `"`)
	if ch == "" {
		t.Fatal("registration header challenge is empty")
	}
	return ch
}

func TestConsumeChallengeReplayFails(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)
	plain, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := store.AddChallenge(ctx, plain)
	if err != nil {
		t.Fatalf("AddChallenge() error = %v", err)
	}
	if ch == "" {
		t.Fatal("AddChallenge() returned empty challenge")
	}
	if err := store.ConsumeChallenge(ctx, plain, ch); err != nil {
		t.Fatalf("first ConsumeChallenge() error = %v", err)
	}
	if err := store.ConsumeChallenge(ctx, plain, ch); err == nil {
		t.Fatal("replay ConsumeChallenge() succeeded, want failure")
	}
}

func TestConsumeChallengeExpiredFails(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)
	plain, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := store.AddChallenge(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(6 * time.Minute)
	if err := store.ConsumeChallenge(ctx, plain, ch); err == nil {
		t.Fatal("ConsumeChallenge() after 6 minutes succeeded, want failure")
	}
}

func TestLoginOffersRegistrationWhenDBSCOn(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}

	req := loginRequest("/", "user@example.test", "pw")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	header := rec.Header().Get(headerSecureSessionRegistration)
	ch := parseRegistrationChallenge(t, header)
	token := rec.Result().Cookies()[0].Value
	claims, err := a.Tokens.Validate(token, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ConsumeChallenge(context.Background(), claims.SessionID, ch); err != nil {
		t.Fatalf("ConsumeChallenge(%q) error = %v", ch, err)
	}
}

func TestOAuthLoginOffersRegistrationWhenDBSCOn(t *testing.T) {
	e := newOAuthEnv(t)
	e.a.Tokens.dbsc = true
	e.linkFakeUser()
	rec := e.finishOAuth("google", "")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	header := rec.Header().Get(headerSecureSessionRegistration)
	ch := parseRegistrationChallenge(t, header)
	sess := cookieNamed(t, rec, SessionCookieName)
	claims, err := e.a.Tokens.Validate(sess.Value, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.ConsumeChallenge(context.Background(), claims.SessionID, ch); err != nil {
		t.Fatalf("ConsumeChallenge(%q) error = %v", ch, err)
	}
}

func TestLoginOmitsRegistrationWhenDBSCOff(t *testing.T) {
	a, _ := testAuth(t, nil)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}
	req := loginRequest("/", "user@example.test", "pw")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if got := rec.Header().Get(headerSecureSessionRegistration); got != "" {
		t.Fatalf("Secure-Session-Registration = %q, want empty", got)
	}
}

func TestNewTokenServiceDefaultDBSCFalse(t *testing.T) {
	cfg := validConfig(t)
	if cfg.DBSC {
		t.Fatal("zero Config.DBSC = true, want false")
	}
	svc, err := NewTokenService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if svc.dbsc {
		t.Fatal("NewTokenService default DBSC = true, want false")
	}
}

func TestSetBoundCookieAttributes(t *testing.T) {
	const token = "bound.jwt.token"
	rec := httptest.NewRecorder()
	SetBoundCookie(rec, token)

	if BoundCookieName != "__Host-session-bound" {
		t.Fatalf("BoundCookieName = %q, want __Host-session-bound", BoundCookieName)
	}
	c := parseSingleSetCookie(t, rec)
	if c.Name != BoundCookieName {
		t.Fatalf("Name = %q, want %q", c.Name, BoundCookieName)
	}
	if c.Value != token {
		t.Fatalf("Value = %q, want %q", c.Value, token)
	}
	if c.Path != "/" {
		t.Fatalf("Path = %q, want /", c.Path)
	}
	if c.Domain != "" {
		t.Fatalf("Domain = %q, want empty", c.Domain)
	}
	if !c.HttpOnly {
		t.Fatal("HttpOnly = false, want true")
	}
	if !c.Secure {
		t.Fatal("Secure = false, want true")
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("SameSite = %v, want Strict", c.SameSite)
	}
	if c.MaxAge != boundCookieMaxAge {
		t.Fatalf("MaxAge = %d, want %d", c.MaxAge, boundCookieMaxAge)
	}
	if boundCookieMaxAge != 600 {
		t.Fatalf("boundCookieMaxAge = %d, want 600", boundCookieMaxAge)
	}
	if boundTokenLifetime < 5*time.Minute {
		t.Fatalf("boundTokenLifetime = %v, want at least 5 minutes", boundTokenLifetime)
	}
	raw := rawSetCookie(t, rec)
	if strings.Contains(strings.ToLower(raw), "domain=") {
		t.Fatalf("raw Set-Cookie has Domain=: %s", raw)
	}
}

func TestBoundTokenRoundTripClaims(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	svc := mustService(t, clock)
	token, err := svc.Sign(TokenTypeSessionBound, testClaims())
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Validate(token, TokenTypeSessionBound)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccountID != "acct_1" || got.UserID != "user_1" || got.SessionID != "sess_1" {
		t.Fatalf("bound claims = %+v, want aud/sub/sid acct_1/user_1/sess_1", got)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Time.Equal(clock.Now().Add(boundTokenLifetime)) {
		t.Fatalf("bound exp = %v, want now+%v", got.ExpiresAt, boundTokenLifetime)
	}
}

func TestSessionTokenRejectedAsBound(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	svc := mustService(t, clock)
	token, err := svc.Sign(TokenTypeSession, testClaims())
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Validate(token, TokenTypeSessionBound)
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Validate(session, bound typ) error = %v, want ErrInvalidToken", err)
	}
	if got != nil {
		t.Fatal("Validate returned claims on typ mismatch")
	}
}
