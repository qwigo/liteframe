package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubVerifier struct {
	accountID, userID string
	err               error
	calls             atomic.Int32
}

func (s *stubVerifier) Verify(ctx context.Context, email, password string) (string, string, error) {
	s.calls.Add(1)
	if s.err != nil {
		DummyCompare(password)
		return "", "", s.err
	}
	return s.accountID, s.userID, nil
}

func loginRequest(next, email, password string) *http.Request {
	form := url.Values{}
	form.Set("email", email)
	form.Set("password", password)
	form.Set("next", next)
	req := httptest.NewRequest(http.MethodPost, "https://example.test/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.0.2.1:1234"
	return req
}

func TestLoginSuccessRedirectsToSafeNext(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, _ := testAuth(t, clock)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}

	req := loginRequest("/a?b=1", "user@example.test", "pw")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/a?b=1" {
		t.Fatalf("Location = %q, want /a?b=1", rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Set-Cookie count = %d, want 1", len(cookies))
	}
	assertHostSessionCookie(t, rec, cookies[0].Value, http.SameSiteStrictMode, true)
	if _, err := a.Tokens.Validate(cookies[0].Value, TokenTypeSession); err != nil {
		t.Fatalf("session cookie is not a valid JWT: %v", err)
	}
}

func TestLoginRejectsOffSiteNext(t *testing.T) {
	a, _ := testAuth(t, nil)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}
	req := loginRequest("https://evil.com", "user@example.test", "pw")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/" {
		t.Fatalf("Location = %q, want /", rec.Header().Get("Location"))
	}
}

func TestLoginInvalidCredentialsSameMessage(t *testing.T) {
	a, _ := testAuth(t, nil)
	a.Verifier = &stubVerifier{err: ErrInvalidCredentials}

	for _, email := range []string{"known@example.test", "unknown@example.test"} {
		req := loginRequest("/", email, "wrong")
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		body, _ := io.ReadAll(rec.Result().Body)
		if string(body) != InvalidCredentialsMessage {
			t.Fatalf("body = %q, want %q", body, InvalidCredentialsMessage)
		}
	}
}

func TestLoginRevokesPreviousSession(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}

	oldPlain, oldToken := issueSession(t, a, store, "acct_1", "user_1")
	req := loginRequest("/", "user@example.test", "pw")
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: oldToken})
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if _, err := store.Check(context.Background(), oldPlain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("old session Check error = %v, want ErrNoSession", err)
	}
	newToken := rec.Result().Cookies()[0].Value
	if newToken == oldToken {
		t.Fatal("login reused the previous token")
	}
	claims, err := a.Tokens.Validate(newToken, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	if claims.SessionID == oldPlain {
		t.Fatal("login reused the previous session ID")
	}
	if _, err := store.Check(context.Background(), claims.SessionID, "acct_1", "user_1"); err != nil {
		t.Fatalf("new session Check error = %v", err)
	}
}

func TestLoginTwoIDsWithoutPriorCookie(t *testing.T) {
	a, store := testAuth(t, nil)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}
	var ids []string
	for i := 0; i < 2; i++ {
		req := loginRequest("/", "user@example.test", "pw")
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, req)
		token := rec.Result().Cookies()[0].Value
		claims, err := a.Tokens.Validate(token, TokenTypeSession)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, claims.SessionID)
	}
	if ids[0] == ids[1] {
		t.Fatal("two logins reused a session ID")
	}
	for _, id := range ids {
		if _, err := store.Check(context.Background(), id, "acct_1", "user_1"); err != nil {
			t.Fatalf("Check(%s) = %v", id, err)
		}
	}
}

func TestLoginAccountRateLimit(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, _ := testAuth(t, clock)
	v := &stubVerifier{err: ErrInvalidCredentials}
	a.Verifier = v
	a.Limiter = NewMemoryLimiter(clock, 0)

	for i := 0; i < AccountFailureLimit; i++ {
		req := loginRequest("/", "user@example.test", "wrong")
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	calls := v.calls.Load()
	req := loginRequest("/", "user@example.test", "wrong")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	retry := rec.Header().Get("Retry-After")
	if retry == "" || retry == "0" {
		t.Fatalf("Retry-After = %q, want > 0", retry)
	}
	if v.calls.Load() != calls {
		t.Fatal("password verify ran after rate limit")
	}

	clock.Advance(FailureWindow)
	req = loginRequest("/", "user@example.test", "wrong")
	rec = httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("after wait status = %d, want 401", rec.Code)
	}
}

func TestLoginUnknownEmailCounted(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, _ := testAuth(t, clock)
	a.Verifier = &stubVerifier{err: ErrInvalidCredentials}
	a.Limiter = NewMemoryLimiter(clock, 0)
	for i := 0; i < AccountFailureLimit; i++ {
		req := loginRequest("/", "nobody@example.test", "wrong")
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	req := loginRequest("/", "nobody@example.test", "wrong")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
}

func TestLoginForgedXFFIgnored(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, _ := testAuth(t, clock)
	a.Verifier = &stubVerifier{err: ErrInvalidCredentials}
	a.Limiter = NewMemoryLimiter(clock, 0)

	for i := 0; i < IPFailureLimit; i++ {
		req := loginRequest("/", "u"+strconv.Itoa(i)+"@example.test", "wrong")
		req.Header.Set("X-Forwarded-For", "1.2.3.4")
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	req := loginRequest("/", "last@example.test", "wrong")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("forged XFF status = %d, want 429 (counted as RemoteAddr)", rec.Code)
	}
}

func TestLoginConcurrentFailuresRespectAccountLimit(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, _ := testAuth(t, clock)
	a.Verifier = &stubVerifier{err: ErrInvalidCredentials}
	a.Limiter = NewMemoryLimiter(clock, 0)
	a.MaxPasswordHash = 64

	const n = 40
	codes := make([]int, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			a.LoginHandler().ServeHTTP(rec, loginRequest("/", "burst@example.test", "wrong"))
			codes[i] = rec.Code
		}(i)
	}
	wg.Wait()

	var n401 int
	for _, c := range codes {
		if c == http.StatusUnauthorized {
			n401++
		}
	}
	if n401 > AccountFailureLimit {
		t.Fatalf("concurrent 401s = %d, want at most %d", n401, AccountFailureLimit)
	}
}

func TestLoginSuccessReleasesLimiterReservation(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, _ := testAuth(t, clock)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}
	a.Limiter = NewMemoryLimiter(clock, 0)
	for i := 0; i < AccountFailureLimit; i++ {
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, loginRequest("/", "ok@example.test", "pw"))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("success %d status = %d, want 303", i+1, rec.Code)
		}
	}
	a.Verifier = &stubVerifier{err: ErrInvalidCredentials}
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, loginRequest("/", "ok@example.test", "wrong"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("first failure after successes status = %d, want 401", rec.Code)
	}
}

func TestLogoutPOSTRevokes(t *testing.T) {
	a, store := testAuth(t, nil)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	req := httptest.NewRequest(http.MethodPost, "https://example.test/logout", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	a.LogoutHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/login" {
		t.Fatalf("Location = %q, want /login", rec.Header().Get("Location"))
	}
	if rec.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("Clear-Site-Data = %q", rec.Header().Get("Clear-Site-Data"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Set-Cookie") == "" {
		t.Fatal("missing clearing Set-Cookie")
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Check after logout = %v, want ErrNoSession", err)
	}
}

func TestLogoutDuplicateCookiesRevoke(t *testing.T) {
	a, store := testAuth(t, nil)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	req := httptest.NewRequest(http.MethodPost, "https://example.test/logout", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	a.LogoutHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("duplicate-cookie logout left session live: %v", err)
	}
}

func TestLogoutGETDoesNotRevoke(t *testing.T) {
	a, store := testAuth(t, nil)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	req := httptest.NewRequest(http.MethodGet, "https://example.test/logout", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	a.LogoutHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); err != nil {
		t.Fatalf("GET logout revoked session: %v", err)
	}
}

func TestLogoutRevokeErrorStillClears(t *testing.T) {
	a, store := testAuth(t, nil)
	a.Logf = func(string, ...any) {}
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	store.FailNext(errors.New("boom"))
	req := httptest.NewRequest(http.MethodPost, "https://example.test/logout", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	a.LogoutHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get(HeaderLogoutIncomplete) != LogoutIncompleteValue {
		t.Fatalf("incomplete header = %q", rec.Header().Get(HeaderLogoutIncomplete))
	}
	if rec.Header().Get("Set-Cookie") == "" {
		t.Fatal("cookies not cleared after failed revoke")
	}
}
