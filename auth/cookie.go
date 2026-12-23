package auth

import (
	"net/http"
	"time"
)

const (
	// SessionCookieName is the session JWT cookie. The __Host- prefix makes
	// browsers reject it unless it is Secure, Path=/, and has no Domain.
	SessionCookieName = "__Host-session"
	// BoundCookieName is the device-bound JWT cookie. Same __Host- rules
	// as SessionCookieName, plus Max-Age 600 (10 minutes).
	BoundCookieName = "__Host-session-bound"

	boundCookieMaxAge  = 600
	boundTokenLifetime = 10 * time.Minute
	boundGracePeriod   = 30 * time.Second
)

// SetSessionCookie writes the session JWT as SessionCookieName.
// sameSite is SameSiteStrict for password login and SameSiteLax for OAuth
// callbacks. Secure and the __Host- prefix cannot be disabled.
func SetSessionCookie(w http.ResponseWriter, value string, sameSite http.SameSite) {
	http.SetCookie(w, hostSessionCookie(value, sameSite, 0, time.Time{}))
}

// ClearSessionCookie expires SessionCookieName so the browser deletes it.
// Attributes match SetSessionCookie (Path=/, Secure, HttpOnly, no Domain)
// with SameSite=Strict, an empty value, Expires at Unix 0, and MaxAge -1.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, hostSessionCookie("", http.SameSiteStrictMode, -1, time.Unix(0, 0)))
}

func hostSessionCookie(value string, sameSite http.SameSite, maxAge int, expires time.Time) *http.Cookie {
	return hostCookie(SessionCookieName, value, sameSite, maxAge, expires)
}

func hostCookie(name, value string, sameSite http.SameSite, maxAge int, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: sameSite,
		MaxAge:   maxAge,
		Expires:  expires,
	}
}

// ReadSessionCookie returns the SessionCookieName value. ok is false when
// the cookie is missing or more than one cookie has that name (treated as
// unauthenticated, not as a store failure).
func ReadSessionCookie(r *http.Request) (value string, ok bool) {
	return readHostCookie(r, SessionCookieName)
}

// OAuthTxCookieName holds the one-time OAuth flow ID. The cookie value is
// the plaintext ID; the server stores the flow under SHA-256 of that ID.
const OAuthTxCookieName = "__Host-oauth-tx"

// oauthTxMaxAge is 10 minutes, matching the stored flow lifetime.
const oauthTxMaxAge = 600

// SetOAuthTxCookie writes OAuthTxCookieName with HttpOnly, Secure, Path=/,
// SameSite=Lax, and Max-Age 600. The value is the random flow ID only.
func SetOAuthTxCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, hostCookie(OAuthTxCookieName, value, http.SameSiteLaxMode, oauthTxMaxAge, time.Time{}))
}

// ClearOAuthTxCookie expires OAuthTxCookieName so the browser deletes it.
func ClearOAuthTxCookie(w http.ResponseWriter) {
	http.SetCookie(w, hostCookie(OAuthTxCookieName, "", http.SameSiteLaxMode, -1, time.Unix(0, 0)))
}

// ReadOAuthTxCookie returns the OAuthTxCookieName value. ok is false when
// the cookie is missing or more than one cookie has that name.
func ReadOAuthTxCookie(r *http.Request) (value string, ok bool) {
	return readHostCookie(r, OAuthTxCookieName)
}

func readHostCookie(r *http.Request, name string) (string, bool) {
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 {
		return "", false
	}
	return cookies[0].Value, true
}

// SetBoundCookie writes the session-bound JWT as BoundCookieName with
// Max-Age 600, SameSite=Strict, Secure, HttpOnly, Path=/, and no Domain.
func SetBoundCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, hostCookie(BoundCookieName, value, http.SameSiteStrictMode, boundCookieMaxAge, time.Time{}))
}

// ReadBoundCookie returns the BoundCookieName value. ok is false when
// the cookie is missing or more than one cookie has that name.
func ReadBoundCookie(r *http.Request) (value string, ok bool) {
	return readHostCookie(r, BoundCookieName)
}

// ClearBoundCookie expires BoundCookieName so the browser deletes it.
// Attributes match SetBoundCookie with an empty value, Expires at Unix 0,
// and MaxAge -1.
func ClearBoundCookie(w http.ResponseWriter) {
	http.SetCookie(w, hostCookie(BoundCookieName, "", http.SameSiteStrictMode, -1, time.Unix(0, 0)))
}
