package auth

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

const (
	headerHXRequest    = "HX-Request"
	headerHXBoosted    = "HX-Boosted"
	headerHXCurrentURL = "HX-Current-URL"
	headerHXRedirect   = "HX-Redirect"
	varyCookie         = "Cookie"
	varyHXRequest      = "HX-Request"
	varyHXBoosted      = "HX-Boosted"
	cacheNoStore       = "no-store"
)

// Authenticator wires token validation, the session store, and optional
// password login. Shared fields are configuration only; per-request
// claims are stored on context.Context, never on Authenticator.
type Authenticator struct {
	Tokens *TokenService
	Store  Store
	// Verifier is required for LoginHandler. Hosts must implement
	// PasswordVerifier; liteframe does not ship users.
	Verifier PasswordVerifier
	// Limiter is the failed-attempt limiter. Nil allows every attempt
	// (tests); production hosts should set a limiter, and a shared
	// limiter when running more than one process.
	Limiter FailedAttemptLimiter
	// TrustedProxies are IP addresses or CIDRs allowed to set
	// X-Forwarded-For. Empty means X-Forwarded-For is ignored.
	TrustedProxies []string
	// MaxPasswordHash limits concurrent password verifies. Zero uses
	// DefaultMaxPasswordHash (4).
	MaxPasswordHash int
	// Logf logs operational messages without session IDs or tokens.
	// Nil uses the standard log package.
	Logf func(format string, args ...any)
	// Notifier is the host email (or other) notifier. Nil is a no-op.
	// Errors from Notifier do not change HTTP status.
	Notifier Notifier
	// Logger is used for structured security events. Nil uses slog.Default.
	Logger *slog.Logger

	hashCh chan struct{} // lazy semaphore; see hashSlots
}

// RequireLogin wraps next so that only requests with a valid session JWT
// and a live store record proceed. Check order: token, session, device
// binding, rotation.
func (a *Authenticator) RequireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAuthCacheHeaders(w)
		if a == nil || a.Tokens == nil || a.Store == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		claims, sess, rot, carried, err := a.authenticate(r)
		if err != nil {
			if errors.Is(err, errBoundCookieRequired) {
				writeUnauthenticated(w, r, false)
				return
			}
			if errors.Is(err, ErrNoSession) || errors.Is(err, ErrInvalidToken) {
				writeUnauthenticated(w, r, carried)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if rot.IssuePendingToken {
			if err := a.writePendingCookie(w, claims, rot.PendingRID); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		r = r.WithContext(withClaims(r.Context(), claims))
		r = r.WithContext(withSession(r.Context(), sess))
		next.ServeHTTP(w, r)
	})
}

func (a *Authenticator) writePendingCookie(w http.ResponseWriter, claims *Claims, pendingRID string) error {
	next := Claims{
		AccountID:  claims.AccountID,
		UserID:     claims.UserID,
		SessionID:  claims.SessionID,
		RotationID: pendingRID,
		ExpiresAt:  claims.ExpiresAt,
	}
	token, err := a.Tokens.Sign(TokenTypeSession, next)
	if err != nil {
		return err
	}
	SetSessionCookie(w, token, http.SameSiteStrictMode)
	return nil
}

func (a *Authenticator) authenticate(r *http.Request) (claims *Claims, sess *Session, rot RotationOutcome, carried bool, err error) {
	claims, sess, carried, err = a.lookupSession(r)
	if err != nil {
		return claims, sess, rot, carried, err
	}
	if err = a.requireDeviceBinding(r, claims, sess); err != nil {
		return claims, sess, rot, carried, err
	}
	rot, err = a.Store.CompareRotation(r.Context(), claims.SessionID, claims.RotationID)
	if err != nil {
		return claims, sess, rot, carried, err
	}
	if rot.Status == RotationReuse {
		account, user := "", ""
		if claims != nil {
			account, user = claims.AccountID, claims.UserID
		}
		a.logSecurity(r, EventReuse, account, user)
		a.notify(r, NotifyReuseDetected, account, user)
		return claims, sess, rot, carried, ErrNoSession
	}
	return claims, sess, rot, carried, nil
}

func (a *Authenticator) lookupSession(r *http.Request) (claims *Claims, sess *Session, carried bool, err error) {
	cookies := r.CookiesNamed(SessionCookieName)
	carried = len(cookies) > 0
	if len(cookies) != 1 {
		return nil, nil, carried, ErrNoSession
	}
	token := cookies[0].Value
	claims, err = a.Tokens.Validate(token, TokenTypeSession)
	if err != nil {
		return nil, nil, carried, err
	}
	sess, err = a.Store.Check(r.Context(), claims.SessionID, claims.AccountID, claims.UserID)
	if err != nil {
		return claims, nil, carried, err
	}
	return claims, sess, carried, nil
}

func (a *Authenticator) requireDeviceBinding(r *http.Request, claims *Claims, sess *Session) error {
	if sess == nil || len(sess.Device.PublicKey) == 0 {
		return nil
	}
	now := a.Tokens.clock.Now()
	if now.Sub(sess.Device.BoundAt) <= boundGracePeriod {
		return nil
	}
	raw, ok := ReadBoundCookie(r)
	if !ok {
		return errBoundCookieRequired
	}
	bound, err := a.Tokens.Validate(raw, TokenTypeSessionBound)
	if err != nil {
		return errBoundCookieRequired
	}
	if bound.AccountID != claims.AccountID || bound.UserID != claims.UserID || bound.SessionID != claims.SessionID {
		return errBoundCookieRequired
	}
	return nil
}

func writeUnauthenticated(w http.ResponseWriter, r *http.Request, clearCookie bool) {
	writeAuthChallenge(w, r, "/login", clearCookie)
}

func writeReauthRequired(w http.ResponseWriter, r *http.Request) {
	writeAuthChallenge(w, r, "/reauth", false)
}

func writeAuthChallenge(w http.ResponseWriter, r *http.Request, path string, clearCookie bool) {
	if clearCookie {
		ClearSessionCookie(w)
		ClearBoundCookie(w)
	}
	setAuthCacheHeaders(w)

	if isHTMXFragment(r) {
		loc := challengeLocation(path, nextFromHXCurrentURL(r.Header.Get(headerHXCurrentURL), r.Host))
		w.Header().Set(headerHXRedirect, loc)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		next := SafeNext(r.URL.RequestURI())
		http.Redirect(w, r, challengeLocation(path, next), http.StatusFound)
		return
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func isHTMXFragment(r *http.Request) bool {
	if !truthyHX(r.Header.Get(headerHXRequest)) {
		return false
	}
	return !truthyHX(r.Header.Get(headerHXBoosted))
}

func truthyHX(v string) bool {
	v = strings.TrimSpace(strings.ToLower(v))
	return v == "true" || v == "1"
}

func nextFromHXCurrentURL(raw, host string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	if u.Host != "" && u.Host != host {
		return ""
	}
	next := u.RequestURI()
	if next == "" || next == "*" {
		return ""
	}
	safe := SafeNext(next)
	if safe == "/" && next != "/" {
		return ""
	}
	return safe
}

func challengeLocation(path, next string) string {
	if next == "" {
		return path
	}
	v := url.Values{}
	v.Set("next", next)
	return path + "?" + v.Encode()
}

func setAuthCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", cacheNoStore)
	w.Header().Set("Vary", varyCookie+", "+varyHXRequest+", "+varyHXBoosted)
}
