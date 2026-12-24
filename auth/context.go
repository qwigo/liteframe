package auth

import "context"

type ctxKey struct{}
type sessionCtxKey struct{}

func withClaims(ctx context.Context, c *Claims) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

func withSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, sessionCtxKey{}, s)
}

// ClaimsFromContext returns the validated session claims stored by
// RequireLogin. ok is false when the context has no claims.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(*Claims)
	if !ok || c == nil {
		return nil, false
	}
	return c, true
}

// SessionFromContext returns the live session record stored by
// RequireLogin. ok is false when the context has no session.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	s, ok := ctx.Value(sessionCtxKey{}).(*Session)
	if !ok || s == nil {
		return nil, false
	}
	return s, true
}
