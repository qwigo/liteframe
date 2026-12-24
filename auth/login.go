package auth

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	// HeaderLogoutIncomplete is set on POST /logout when session revoke
	// fails. The response is still 303 /login with cookies cleared.
	HeaderLogoutIncomplete = "X-Liteframe-Logout"
	// LogoutIncompleteValue is the HeaderLogoutIncomplete value.
	LogoutIncompleteValue = "incomplete"
	headerClearSiteData   = "Clear-Site-Data"
	clearSiteDataValue    = `"cache", "storage"`
)

var hashSlotsMu sync.Mutex

func (a *Authenticator) hashSlots() chan struct{} {
	hashSlotsMu.Lock()
	defer hashSlotsMu.Unlock()
	if a.hashCh != nil {
		return a.hashCh
	}
	n := a.MaxPasswordHash
	if n <= 0 {
		n = DefaultMaxPasswordHash
	}
	a.hashCh = make(chan struct{}, n)
	return a.hashCh
}

func (a *Authenticator) logf(format string, args ...any) {
	if a != nil && a.Logf != nil {
		a.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// LoginHandler returns a POST-only password login handler. It does not
// render HTML. On success it creates a new session, sets __Host-session
// with SameSite=Strict, and 303s to SafeNext. Failures use 401 and
// InvalidCredentialsMessage whether or not the email exists.
func (a *Authenticator) LoginHandler() http.Handler {
	return http.HandlerFunc(a.serveLogin)
}

func (a *Authenticator) serveLogin(w http.ResponseWriter, r *http.Request) {
	setAuthCacheHeaders(w)
	if a == nil || a.Tokens == nil || a.Store == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeInvalidCredentials(w)
		return
	}
	email := normalizeEmail(r.FormValue("email"))
	password := r.FormValue("password")
	next := r.FormValue("next")

	acctKey := "acct:" + email
	ip := clientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), a.TrustedProxies)
	ipk := "ip:" + ipKey(ip)

	if retry, ok := a.allowKey(acctKey, AccountFailureLimit); !ok {
		a.logSecurity(r, EventRateLimited, "", "")
		writeRateLimited(w, retry)
		return
	}
	if retry, ok := a.allowKey(ipk, IPFailureLimit); !ok {
		a.releaseKey(acctKey)
		a.logSecurity(r, EventRateLimited, "", "")
		writeRateLimited(w, retry)
		return
	}
	counted := false
	defer func() {
		if counted {
			return
		}
		a.releaseKey(acctKey)
		a.releaseKey(ipk)
	}()

	accountID, userID, err := a.verifyPassword(r.Context(), email, password)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			a.recordKey(acctKey, AccountFailureLimit)
			a.recordKey(ipk, IPFailureLimit)
			counted = true
			a.logSecurity(r, EventSignInFailure, "", "")
			writeInvalidCredentials(w)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	if err := a.CompleteLogin(w, r, accountID, userID, next, http.SameSiteStrictMode); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	a.logSecurity(r, EventSignInSuccess, accountID, userID)
	a.notify(r, NotifyNewSignIn, accountID, userID)
}

func (a *Authenticator) allowKey(key string, limit int) (time.Duration, bool) {
	if a.Limiter == nil {
		return 0, true
	}
	return a.Limiter.Allow(key, limit)
}

func (a *Authenticator) recordKey(key string, limit int) {
	if a.Limiter == nil {
		return
	}
	a.Limiter.Record(key, limit)
}

func (a *Authenticator) releaseKey(key string) {
	if a.Limiter == nil {
		return
	}
	a.Limiter.Release(key)
}

func (a *Authenticator) verifyPassword(ctx context.Context, email, password string) (accountID, userID string, err error) {
	if a.Verifier == nil {
		DummyCompare(password)
		return "", "", ErrInvalidCredentials
	}
	slots := a.hashSlots()
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
	return a.Verifier.Verify(ctx, email, password)
}

// CompleteLogin creates a new session for accountID/userID, revokes a
// previous valid session on the request if present, sets the session
// cookie, and 303-redirects to SafeNext(next). Session IDs are never
// reused (Store.Create generates them). sameSite is Strict for password
// login and Lax for later OAuth callbacks.
func (a *Authenticator) CompleteLogin(w http.ResponseWriter, r *http.Request, accountID, userID, next string, sameSite http.SameSite) error {
	if a == nil || a.Tokens == nil || a.Store == nil {
		return errors.New("auth: authenticator is not configured")
	}
	setAuthCacheHeaders(w)
	if prev, _, _, err := a.lookupSession(r); err == nil && prev != nil {
		if err := a.Store.Revoke(r.Context(), prev.SessionID); err != nil {
			return err
		}
		a.logSecurity(r, EventRevocation, prev.AccountID, prev.UserID)
	}
	plain, rec, err := a.Store.Create(r.Context(), CreateSession{
		AccountID: accountID,
		UserID:    userID,
		UserAgent: CoarseUserAgent(r.UserAgent()),
	})
	if err != nil {
		return err
	}
	token, err := a.Tokens.Sign(TokenTypeSession, Claims{
		AccountID:  rec.AccountID,
		UserID:     rec.UserID,
		SessionID:  plain,
		RotationID: rec.Rotation.CurrentID,
	})
	if err != nil {
		_ = a.Store.Revoke(r.Context(), plain)
		return err
	}
	if a.Tokens.dbsc {
		ch, err := a.Store.AddChallenge(r.Context(), plain)
		if err != nil {
			_ = a.Store.Revoke(r.Context(), plain)
			return err
		}
		w.Header().Set(headerSecureSessionRegistration, formatRegistrationHeader(ch))
	}
	SetSessionCookie(w, token, sameSite)
	http.Redirect(w, r, SafeNext(next), http.StatusSeeOther)
	return nil
}

// LogoutHandler returns a POST-only logout handler. GET does not revoke
// the session. POST revokes when a session is present, always clears
// cookies, sets Clear-Site-Data, and 303s to /login. If revoke fails,
// cookies are still cleared and HeaderLogoutIncomplete is set.
func (a *Authenticator) LogoutHandler() http.Handler {
	return http.HandlerFunc(a.serveLogout)
}

func (a *Authenticator) serveLogout(w http.ResponseWriter, r *http.Request) {
	setAuthCacheHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	incomplete := false
	cookies := r.CookiesNamed(SessionCookieName)
	if a == nil || a.Tokens == nil || a.Store == nil {
		if len(cookies) > 0 {
			incomplete = true
			if a != nil {
				a.logf("auth: session revoke failed during logout; sign-out may be incomplete")
			}
		}
	} else if len(cookies) > 0 {
		seen := make(map[string]struct{}, len(cookies))
		for _, c := range cookies {
			if _, dup := seen[c.Value]; dup {
				continue
			}
			seen[c.Value] = struct{}{}
			claims, err := a.Tokens.Validate(c.Value, TokenTypeSession)
			if err != nil || claims == nil {
				continue
			}
			if err := a.Store.Revoke(r.Context(), claims.SessionID); err != nil {
				incomplete = true
				a.logf("auth: session revoke failed during logout; sign-out may be incomplete")
			} else {
				a.logSecurity(r, EventLogout, claims.AccountID, claims.UserID)
			}
		}
	}

	ClearSessionCookie(w)
	ClearBoundCookie(w)
	w.Header().Set(headerClearSiteData, clearSiteDataValue)
	if incomplete {
		w.Header().Set(HeaderLogoutIncomplete, LogoutIncompleteValue)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func writeInvalidCredentials(w http.ResponseWriter) {
	setAuthCacheHeaders(w)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, InvalidCredentialsMessage)
}

func writeRateLimited(w http.ResponseWriter, retry time.Duration) {
	setAuthCacheHeaders(w)
	sec := int(retry.Seconds())
	if sec < 1 {
		sec = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(sec))
	w.WriteHeader(http.StatusTooManyRequests)
}
