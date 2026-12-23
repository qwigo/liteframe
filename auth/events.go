package auth

import (
	"log/slog"
	"net/http"
)

const (
	// EventSignInSuccess is logged after a password login creates a session.
	EventSignInSuccess = "signin_success"
	// EventSignInFailure is logged for invalid credentials.
	EventSignInFailure = "signin_failure"
	// EventLogout is logged on POST /logout when a session was present.
	EventLogout = "logout"
	// EventRevocation is logged when a session is revoked outside reuse.
	EventRevocation = "revocation"
	// EventReuse is logged when CompareRotation detects rid reuse.
	EventReuse = "reuse"
	// EventRateLimited is logged when login or reauth is locked out.
	EventRateLimited = "rate_limited"
)

func (a *Authenticator) logger() *slog.Logger {
	if a != nil && a.Logger != nil {
		return a.Logger
	}
	return slog.Default()
}

func (a *Authenticator) logSecurity(r *http.Request, event, accountID, userID string) {
	meta := EventMeta{}
	if a != nil {
		meta = a.eventMeta(r)
	}
	a.logger().Info("auth event",
		slog.String("event", event),
		slog.String("account_id", stripControl(accountID)),
		slog.String("user_id", stripControl(userID)),
		slog.String("addr", meta.Addr),
		slog.String("ua", meta.UA),
	)
}
