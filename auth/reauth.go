package auth

import (
	"errors"
	"net/http"
	"time"
)

const (
	// DefaultRecentAuthMaxAge is the default maximum age of LastFullSignIn
	// for RequireRecentAuth.
	DefaultRecentAuthMaxAge = 10 * time.Minute
)

// RequireRecentAuth wraps next so that the session's last full sign-in is
// no older than maxAge. A non-positive maxAge uses DefaultRecentAuthMaxAge.
// Place it inside RequireLogin. Rotation and last-seen updates do not
// refresh last full sign-in. Provider reauth (OAuth start with reauth=1
// plus ID token auth_time) is implemented by OAuth.CallbackHandler.
// Failures use the same status table as RequireLogin but redirect to
// /reauth (cookie is not cleared).
func (a *Authenticator) RequireRecentAuth(maxAge time.Duration, next http.Handler) http.Handler {
	if maxAge <= 0 {
		maxAge = DefaultRecentAuthMaxAge
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAuthCacheHeaders(w)
		if a == nil || a.Tokens == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		sess, ok := SessionFromContext(r.Context())
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		now := a.Tokens.clock.Now()
		if now.Sub(sess.LastFullSignIn) > maxAge {
			writeReauthRequired(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ReauthHandler returns a POST-only handler that re-checks the password
// for the session's user only. A matching password revokes the current
// session, creates a new one (refreshing last full sign-in), and 303s to
// SafeNext. Another user's correct password does not satisfy reauth.
func (a *Authenticator) ReauthHandler() http.Handler {
	return http.HandlerFunc(a.serveReauth)
}

func (a *Authenticator) serveReauth(w http.ResponseWriter, r *http.Request) {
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

	claims, sess, _, carried, err := a.authenticate(r)
	if err != nil {
		if errors.Is(err, ErrNoSession) || errors.Is(err, ErrInvalidToken) {
			writeUnauthenticated(w, r, carried)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	if err := r.ParseForm(); err != nil {
		writeInvalidCredentials(w)
		return
	}
	email := normalizeEmail(r.FormValue("email"))
	password := r.FormValue("password")
	next := r.FormValue("next")

	// Limit by the session user, not the form email, so another user's
	// address is not locked out from this device's reauth attempts.
	acctKey := "reauth:" + claims.AccountID + ":" + claims.UserID
	ip := clientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), a.TrustedProxies)
	ipk := "ip:" + ipKey(ip)

	if retry, ok := a.allowKey(acctKey, AccountFailureLimit); !ok {
		a.logSecurity(r, EventRateLimited, claims.AccountID, claims.UserID)
		writeRateLimited(w, retry)
		return
	}
	if retry, ok := a.allowKey(ipk, IPFailureLimit); !ok {
		a.releaseKey(acctKey)
		a.logSecurity(r, EventRateLimited, claims.AccountID, claims.UserID)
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
			a.logSecurity(r, EventSignInFailure, claims.AccountID, claims.UserID)
			writeInvalidCredentials(w)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if accountID != claims.AccountID || userID != claims.UserID ||
		accountID != sess.AccountID || userID != sess.UserID {
		a.recordKey(acctKey, AccountFailureLimit)
		a.recordKey(ipk, IPFailureLimit)
		counted = true
		a.logSecurity(r, EventSignInFailure, claims.AccountID, claims.UserID)
		writeInvalidCredentials(w)
		return
	}

	if err := a.CompleteLogin(w, r, accountID, userID, next, http.SameSiteStrictMode); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}
