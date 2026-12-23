package auth

import "net/http"

// SessionCookieName is the session JWT cookie. The __Host- prefix makes
// browsers reject it unless it is Secure, Path=/, and has no Domain.
const SessionCookieName = "__Host-session"

// SetSessionCookie writes the session JWT as SessionCookieName.
// sameSite is SameSiteStrict for password login and SameSiteLax for OAuth
// callbacks. Secure and the __Host- prefix cannot be disabled.
func SetSessionCookie(w http.ResponseWriter, value string, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: sameSite,
	})
}

// ReadSessionCookie returns the SessionCookieName value. ok is false when
// the cookie is missing or more than one cookie has that name (treated as
// unauthenticated, not as a store failure).
func ReadSessionCookie(r *http.Request) (value string, ok bool) {
	cookies := r.CookiesNamed(SessionCookieName)
	if len(cookies) != 1 {
		return "", false
	}
	return cookies[0].Value, true
}
