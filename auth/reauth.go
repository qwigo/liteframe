package auth

import (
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
// refresh last full sign-in. Failures use the same status table as
// RequireLogin but redirect to /reauth (cookie is not cleared).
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
