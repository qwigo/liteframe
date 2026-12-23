package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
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

func TestDBSCRegisterOnce(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token, priv, ch := boundSession(t, a, store)

	rec := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != cacheNoStore {
		t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("register response has Access-Control-Allow-Origin")
	}
	var body dbscSessionInstructions
	if err := json.NewDecoder(rec.Result().Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.SessionIdentifier == "" || body.SessionIdentifier == plain {
		t.Fatalf("session_identifier = %q, want a distinct non-empty value", body.SessionIdentifier)
	}
	if body.RefreshURL != DBSCRefreshPath {
		t.Fatalf("refresh_url = %q, want %s", body.RefreshURL, DBSCRefreshPath)
	}
	if body.Scope.IncludeSite {
		t.Fatal("include_site = true, want false")
	}
	if !hasExcludePath(body.Scope.ScopeSpecification, "/static") {
		t.Fatalf("scope_specification = %+v, want exclude /static", body.Scope.ScopeSpecification)
	}
	if len(body.Credentials) != 1 || body.Credentials[0].Type != "cookie" || body.Credentials[0].Name != BoundCookieName {
		t.Fatalf("credentials = %+v", body.Credentials)
	}
	attrs := body.Credentials[0].Attributes
	for _, want := range []string{"Path=/", "Secure", "HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(attrs, want) {
			t.Fatalf("credentials attributes %q missing %s", attrs, want)
		}
	}
	bound := cookieNamed(t, rec, BoundCookieName)
	if _, err := a.Tokens.Validate(bound.Value, TokenTypeSessionBound); err != nil {
		t.Fatalf("bound cookie: %v", err)
	}
	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Device.PublicKey) == 0 || got.Device.Identifier != body.SessionIdentifier {
		t.Fatalf("stored device = %+v", got.Device)
	}
}

func TestDBSCRegisterSecondKeyUnauthorized(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token, priv, ch := boundSession(t, a, store)
	rec := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if rec.Code != http.StatusOK {
		t.Fatalf("first status = %d", rec.Code)
	}
	first, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}

	other := mustP256(t)
	ch2, err := store.AddChallenge(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	rec = doDBSCRegister(t, a, token, signDBSCProof(t, other, ch2, true, jwt.SigningMethodES256, dbscProofTyp))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("second status = %d, want 401", rec.Code)
	}
	second, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if string(second.Device.PublicKey) != string(first.Device.PublicKey) {
		t.Fatal("stored public key changed on second register")
	}
	if second.Device.Identifier != first.Device.Identifier {
		t.Fatal("session_identifier changed on second register")
	}
}

func TestDBSCRegisterWrongProofUnauthorized(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	_, token, priv, _ := boundSession(t, a, store)
	rec := doDBSCRegister(t, a, token, signDBSCProof(t, priv, "not-the-challenge", true, jwt.SigningMethodES256, dbscProofTyp))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("error response has Access-Control-Allow-Origin")
	}
}

func TestDBSCRefreshMissingProofForbidden(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	sess, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.test"+DBSCRefreshPath, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	req.Header.Set(headerSecSecureSessionID, strconv.Quote(sess.Device.Identifier))
	rec := httptest.NewRecorder()
	a.DBSCRefreshHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	got := rec.Header().Get(headerSecureSessionChallenge)
	if got == "" {
		t.Fatal("missing Secure-Session-Challenge")
	}
	if !strings.Contains(got, strconv.Quote(sess.Device.Identifier)) {
		t.Fatalf("challenge header = %q, want id %q", got, sess.Device.Identifier)
	}
}

func TestDBSCRefreshWrongSessionIDUnauthorized(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	_, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.test"+DBSCRefreshPath, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	req.Header.Set(headerSecSecureSessionID, strconv.Quote("not-the-id"))
	req.Header.Set(headerSecureSessionResponse, `"`+signDBSCProof(t, priv, "x", false, jwt.SigningMethodES256, dbscProofTyp)+`"`)
	rec := httptest.NewRecorder()
	a.DBSCRefreshHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestDBSCRefreshValidProofSetsBoundCookie(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	sess, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	refreshCh := parseChallengeValue(t, reg.Header().Get(headerSecureSessionChallenge))
	before := snapshotRotation(sess)

	proof := signDBSCProof(t, priv, refreshCh, false, jwt.SigningMethodES256, dbscProofTyp)
	req := httptest.NewRequest(http.MethodPost, "https://example.test"+DBSCRefreshPath, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	req.Header.Set(headerSecSecureSessionID, strconv.Quote(sess.Device.Identifier))
	req.Header.Set(headerSecureSessionResponse, `"`+proof+`"`)
	rec := httptest.NewRecorder()
	a.DBSCRefreshHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("refresh response has Access-Control-Allow-Origin")
	}
	bound := cookieNamed(t, rec, BoundCookieName)
	if _, err := a.Tokens.Validate(bound.Value, TokenTypeSessionBound); err != nil {
		t.Fatalf("bound cookie: %v", err)
	}
	after, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if rotationChanged(before, after.Rotation) {
		t.Fatalf("rotation changed: before=%+v after=%+v", before, after.Rotation)
	}
}

func TestDBSCRefreshDoesNotIssuePending(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	clock.Advance(RotationInterval)
	sess, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Rotation.PendingID != "" {
		t.Fatal("pending rid already set before refresh")
	}
	refreshCh, err := store.AddChallenge(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	proof := signDBSCProof(t, priv, refreshCh, false, jwt.SigningMethodES256, dbscProofTyp)
	req := httptest.NewRequest(http.MethodPost, "https://example.test"+DBSCRefreshPath, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	req.Header.Set(headerSecSecureSessionID, strconv.Quote(sess.Device.Identifier))
	req.Header.Set(headerSecureSessionResponse, `"`+proof+`"`)
	rec := httptest.NewRecorder()
	a.DBSCRefreshHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	after, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if after.Rotation.PendingID != "" {
		t.Fatalf("refresh created pending rid %q", after.Rotation.PendingID)
	}
}

func TestRequireLoginBoundSessionNeedsCookieAfterGrace(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	clock.Advance(31 * time.Second)

	rec := hitProtected(t, a, token)
	if rec.Code == http.StatusOK {
		t.Fatal("session cookie alone succeeded after grace, want unauthenticated")
	}
	assertNoClearCookie(t, rec)
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); err != nil {
		t.Fatalf("session revoked on bound failure: %v", err)
	}
}

func TestRequireLoginBoundGraceAllowsSessionAlone(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	_, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	clock.Advance(29 * time.Second)

	rec := hitProtected(t, a, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 inside 30s grace", rec.Code)
	}
}

func TestRequireLoginStolenPairExpires(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	bound := cookieNamed(t, reg, BoundCookieName)
	clock.Advance(11 * time.Minute)

	rec := hitProtectedWithBound(t, a, token, bound.Value)
	if rec.Code == http.StatusOK {
		t.Fatal("expired bound cookie succeeded, want unauthenticated")
	}
	assertNoClearCookie(t, rec)
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); err != nil {
		t.Fatalf("session revoked: %v", err)
	}
}

func TestRequireLoginSessionTokenAsBoundRefused(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	_, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	clock.Advance(31 * time.Second)

	rec := hitProtectedWithBound(t, a, token, token)
	if rec.Code == http.StatusOK {
		t.Fatal("session token as bound cookie succeeded")
	}
	assertNoClearCookie(t, rec)
}

func TestRequireLoginSkippedHeaderDoesNotGrantAccess(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	_, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	clock.Advance(31 * time.Second)

	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	req.Header.Set(headerSecureSessionSkipped, "1")
	rec := httptest.NewRecorder()
	protected(a).ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("Secure-Session-Skipped granted access")
	}
	assertNoClearCookie(t, rec)
}

func TestRequireLoginUnboundSessionNeedsNoBoundCookie(t *testing.T) {
	a, store := testAuth(t, nil)
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	rec := hitProtected(t, a, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("unbound session status = %d, want 200", rec.Code)
	}
}

func TestRequireLoginValidBoundCookieSucceeds(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	_, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	bound := cookieNamed(t, reg, BoundCookieName)
	clock.Advance(31 * time.Second)
	rec := hitProtectedWithBound(t, a, token, bound.Value)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 with valid bound cookie", rec.Code)
	}
}

func TestDBSCRegisterDoesNotIssuePending(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	clock.Advance(RotationInterval)
	priv := mustP256(t)
	ch, err := store.AddChallenge(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	rec := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	after, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if after.Rotation.PendingID != "" {
		t.Fatalf("register created pending rid %q", after.Rotation.PendingID)
	}
}

func TestDBSCRegisterAcceptsPendingRID(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	h := protected(a)
	clock.Advance(RotationInterval)
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation status = %d", rec.Code)
	}
	pending := cookieNamed(t, rec, SessionCookieName)
	sess, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Rotation.PendingID == "" {
		t.Fatal("expected pending rid")
	}
	before := snapshotRotation(sess)
	priv := mustP256(t)
	ch, err := store.AddChallenge(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	reg := doDBSCRegister(t, a, pending.Value, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register with pending rid status = %d, want 200", reg.Code)
	}
	after, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if rotationChanged(before, after.Rotation) {
		t.Fatalf("register rotated: before=%+v after=%+v", before, after.Rotation)
	}
}

func TestDBSCRegisterAcceptsPreviousRID(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	h := protected(a)
	clock.Advance(RotationInterval)
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	pending := cookieNamed(t, rec, SessionCookieName)
	req = httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: pending.Value})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("promote status = %d", rec.Code)
	}
	sess, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Rotation.PreviousID == "" {
		t.Fatal("expected previous rid after promotion")
	}
	before := snapshotRotation(sess)
	priv := mustP256(t)
	ch, err := store.AddChallenge(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register with previous rid status = %d, want 200", reg.Code)
	}
	after, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if rotationChanged(before, after.Rotation) {
		t.Fatalf("register rotated: before=%+v after=%+v", before, after.Rotation)
	}
}

func TestRequireLoginBoundCookieWrongSessionRefused(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuthDBSC(t, clock)
	_, token, priv, ch := boundSession(t, a, store)
	reg := doDBSCRegister(t, a, token, signDBSCProof(t, priv, ch, true, jwt.SigningMethodES256, dbscProofTyp))
	if reg.Code != http.StatusOK {
		t.Fatalf("register status = %d", reg.Code)
	}
	otherPlain, otherToken := issueSession(t, a, store, "acct_1", "user_1")
	otherKey, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BindDevice(context.Background(), otherPlain, otherKey); err != nil {
		t.Fatal(err)
	}
	bound := cookieNamed(t, reg, BoundCookieName)
	clock.Advance(31 * time.Second)
	rec := hitProtectedWithBound(t, a, otherToken, bound.Value)
	if rec.Code == http.StatusOK {
		t.Fatal("bound cookie from another session succeeded")
	}
	assertNoClearCookie(t, rec)
}

func TestLogoutClearsBoundCookie(t *testing.T) {
	a, store := testAuth(t, nil)
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	req := httptest.NewRequest(http.MethodPost, "https://example.test/logout", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	a.LogoutHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	var clearedBound bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == BoundCookieName && c.MaxAge < 0 {
			clearedBound = true
		}
	}
	if !clearedBound {
		t.Fatal("logout did not clear bound cookie")
	}
}

func TestRegisterProofVerifies(t *testing.T) {
	priv := mustP256(t)
	proof := signDBSCProof(t, priv, "challenge-1", true, jwt.SigningMethodES256, "dbsc+jwt")
	pub, jti, err := parseDBSCProof(proof, dbscProofRegister, nil)
	if err != nil {
		t.Fatalf("parseDBSCProof() error = %v", err)
	}
	if jti != "challenge-1" {
		t.Fatalf("jti = %q, want challenge-1", jti)
	}
	want, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(pub) != string(want) {
		t.Fatal("parsed public key does not match signer")
	}
	quoted := `"` + proof + `"`
	pub2, jti2, err := parseDBSCProof(quoted, dbscProofRegister, nil)
	if err != nil {
		t.Fatalf("quoted parseDBSCProof() error = %v", err)
	}
	if jti2 != jti || string(pub2) != string(pub) {
		t.Fatal("quoted proof parsed differently")
	}
}

func TestRefreshProofWithJWKFails(t *testing.T) {
	priv := mustP256(t)
	stored, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	proof := signDBSCProof(t, priv, "challenge-1", true, jwt.SigningMethodES256, "dbsc+jwt")
	pub, jti, err := parseDBSCProof(proof, dbscProofRefresh, stored)
	if err == nil {
		t.Fatal("refresh proof with jwk succeeded, want failure")
	}
	if pub != nil || jti != "" {
		t.Fatal("error must return nil key and empty jti")
	}
}

func TestProofTooLongFails(t *testing.T) {
	raw := strings.Repeat("a", 4097)
	pub, jti, err := parseDBSCProof(raw, dbscProofRegister, nil)
	if err == nil {
		t.Fatal("4097-byte proof succeeded, want failure")
	}
	if pub != nil || jti != "" {
		t.Fatal("error must return nil key and empty jti")
	}
}

func TestProofRejectsHS256AndWrongTyp(t *testing.T) {
	priv := mustP256(t)
	stored, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"jti": "c"})
	hs.Header["typ"] = dbscProofTyp
	hs.Header["jwk"] = p256JWK(t, priv)
	hsTok, err := hs.SignedString([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	pub, jti, err := parseDBSCProof(hsTok, dbscProofRegister, nil)
	if err == nil || pub != nil || jti != "" {
		t.Fatal("HS256 proof must fail with nil key")
	}

	wrongTyp := signDBSCProof(t, priv, "c", true, jwt.SigningMethodES256, "JWT")
	pub, jti, err = parseDBSCProof(wrongTyp, dbscProofRegister, nil)
	if err == nil || pub != nil || jti != "" {
		t.Fatal("wrong typ must fail with nil key")
	}

	refreshOK := signDBSCProof(t, priv, "c", false, jwt.SigningMethodES256, "dbsc+jwt")
	pub, jti, err = parseDBSCProof(refreshOK, dbscProofRefresh, stored)
	if err != nil {
		t.Fatalf("refresh without jwk error = %v", err)
	}
	if jti != "c" {
		t.Fatalf("jti = %q, want c", jti)
	}
	if pub != nil {
		t.Fatal("refresh path must not return a key")
	}
}

func FuzzProof(f *testing.F) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	valid := signDBSCProof(f, priv, "cv", true, jwt.SigningMethodES256, "dbsc+jwt")
	f.Add("")
	f.Add("a.b.c")
	f.Add(strings.Repeat("a", 4097))
	f.Add(valid)
	f.Add(`"` + valid + `"`)
	f.Fuzz(func(t *testing.T, in string) {
		pub, jti, err := parseDBSCProof(in, dbscProofRegister, nil)
		if err != nil && (pub != nil || jti != "") {
			t.Fatal("err must return nil key and empty jti")
		}
		if err == nil && (len(pub) == 0 || jti == "") {
			t.Fatal("success must return a key and jti")
		}
		pub, jti, err = parseDBSCProof(in, dbscProofRefresh, pub)
		if err != nil && (pub != nil || jti != "") {
			t.Fatal("refresh err must return nil key and empty jti")
		}
	})
}

func boundSession(t *testing.T, a *Authenticator, store *MemoryStore) (plain, token string, priv *ecdsa.PrivateKey, challenge string) {
	t.Helper()
	plain, token = issueSession(t, a, store, "acct_1", "user_1")
	priv = mustP256(t)
	var err error
	challenge, err = store.AddChallenge(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	return plain, token, priv, challenge
}

func doDBSCRegister(t *testing.T, a *Authenticator, sessionToken, proof string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://example.test"+DBSCRegisterPath, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sessionToken})
	req.Header.Set(headerSecureSessionResponse, `"`+proof+`"`)
	rec := httptest.NewRecorder()
	a.DBSCRegisterHandler().ServeHTTP(rec, req)
	return rec
}

func protected(a *Authenticator) http.Handler {
	return a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

func hitProtected(t *testing.T, a *Authenticator, sessionToken string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sessionToken})
	rec := httptest.NewRecorder()
	protected(a).ServeHTTP(rec, req)
	return rec
}

func hitProtectedWithBound(t *testing.T, a *Authenticator, sessionToken, boundToken string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sessionToken})
	req.AddCookie(&http.Cookie{Name: BoundCookieName, Value: boundToken})
	rec := httptest.NewRecorder()
	protected(a).ServeHTTP(rec, req)
	return rec
}

func assertNoClearCookie(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if (c.Name == SessionCookieName || c.Name == BoundCookieName) && c.MaxAge < 0 {
			t.Fatalf("cleared cookie %s", c.Name)
		}
	}
}

func parseChallengeValue(t *testing.T, header string) string {
	t.Helper()
	if header == "" {
		t.Fatal("empty Secure-Session-Challenge")
	}
	s, err := strconv.Unquote(strings.SplitN(header, ";", 2)[0])
	if err != nil || s == "" {
		t.Fatalf("challenge header = %q", header)
	}
	return s
}

func hasExcludePath(rules []dbscScopeRule, path string) bool {
	for _, r := range rules {
		if r.Type == "exclude" && r.Path == path {
			return true
		}
	}
	return false
}

func snapshotRotation(rec *Session) RotationState {
	return rec.Rotation
}

func rotationChanged(a, b RotationState) bool {
	return a.CurrentID != b.CurrentID || a.PendingID != b.PendingID || a.PreviousID != b.PreviousID ||
		!a.CurrentAt.Equal(b.CurrentAt) || !a.PreviousUntil.Equal(b.PreviousUntil)
}

func mustP256(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func p256JWK(t testing.TB, priv *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	raw, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		t.Fatalf("uncompressed public key length = %d", len(raw))
	}
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
}

func signDBSCProof(t testing.TB, priv *ecdsa.PrivateKey, jti string, includeJWK bool, method jwt.SigningMethod, typ string) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, jwt.MapClaims{"jti": jti})
	tok.Header["typ"] = typ
	if includeJWK {
		tok.Header["jwk"] = p256JWK(t, priv)
	}
	s, err := tok.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
