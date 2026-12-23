package auth

import (
	"errors"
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
	// Clock is used by WaitSessionOrStop. Nil uses RealClock.
	Clock Clock
	// TrustedProxies are IP addresses or CIDRs allowed to set
	// X-Forwarded-For. Empty means X-Forwarded-For is ignored.
	TrustedProxies []string
	// MaxPasswordHash limits concurrent password verifies. Zero uses
	// DefaultMaxPasswordHash (4).
	MaxPasswordHash int
	// Logf logs operational messages without session IDs or tokens.
	// Nil uses the standard log package.
	Logf func(format string, args ...any)

	hashCh chan struct{} // lazy semaphore; see hashSlots
}

// RequireLogin wraps next so that only requests with a valid session JWT
// and a live store record proceed. Check order: token, session, (device
// later), (rotation later).
func (a *Authenticator) RequireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAuthCacheHeaders(w)
		if a == nil || a.Tokens == nil || a.Store == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		claims, carried, err := a.authenticate(r)
		if err != nil {
			if errors.Is(err, ErrNoSession) || errors.Is(err, ErrInvalidToken) {
				writeUnauthenticated(w, r, carried)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		r = r.WithContext(withClaims(r.Context(), claims))
		next.ServeHTTP(w, r)
	})
}

func (a *Authenticator) authenticate(r *http.Request) (claims *Claims, carried bool, err error) {
	cookies := r.CookiesNamed(SessionCookieName)
	carried = len(cookies) > 0
	if len(cookies) != 1 {
		return nil, carried, ErrNoSession
	}
	token := cookies[0].Value
	claims, err = a.Tokens.Validate(token, TokenTypeSession)
	if err != nil {
		return nil, carried, err
	}
	_, err = a.Store.Check(r.Context(), claims.SessionID, claims.AccountID, claims.UserID)
	if err != nil {
		return nil, carried, err
	}
	return claims, carried, nil
}

func writeUnauthenticated(w http.ResponseWriter, r *http.Request, clearCookie bool) {
	if clearCookie {
		ClearSessionCookie(w)
	}
	setAuthCacheHeaders(w)

	if isHTMXFragment(r) {
		loc := loginLocation(nextFromHXCurrentURL(r.Header.Get(headerHXCurrentURL), r.Host))
		w.Header().Set(headerHXRedirect, loc)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		next := SafeNext(r.URL.RequestURI())
		http.Redirect(w, r, loginLocation(next), http.StatusFound)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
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

func loginLocation(next string) string {
	if next == "" {
		return "/login"
	}
	v := url.Values{}
	v.Set("next", next)
	return "/login?" + v.Encode()
}

func setAuthCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", cacheNoStore)
	w.Header().Set("Vary", varyCookie+", "+varyHXRequest+", "+varyHXBoosted)
}
