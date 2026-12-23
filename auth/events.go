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

// SecurityLogger writes structured security events. Request-derived
// values must already have control characters stripped. Session IDs,
// tokens, and cookies must not be passed as fields.
type SecurityLogger struct {
	Logger *slog.Logger
}

func (l *SecurityLogger) logger() *slog.Logger {
	if l != nil && l.Logger != nil {
		return l.Logger
	}
	return slog.Default()
}

// Event logs event, account, user, client address, and user-agent.
func (l *SecurityLogger) Event(event, accountID, userID, addr, ua string) {
	l.logger().Info("auth event",
		slog.String("event", event),
		slog.String("account_id", stripControl(accountID)),
		slog.String("user_id", stripControl(userID)),
		slog.String("addr", stripControl(addr)),
		slog.String("ua", stripControl(ua)),
	)
}

func (a *Authenticator) security() *SecurityLogger {
	if a == nil {
		return &SecurityLogger{}
	}
	return &SecurityLogger{Logger: a.Logger}
}

func (a *Authenticator) logSecurity(r *http.Request, event, accountID, userID string) {
	meta := EventMeta{}
	if a != nil {
		meta = a.eventMeta(r)
	}
	a.security().Event(event, accountID, userID, meta.Addr, meta.UA)
}
