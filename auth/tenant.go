package auth

import "context"

// AccountScope is the tenant id taken from validated session claims.
// The field is unexported so host code cannot construct a scope for
// another account. Mint it with ScopeFromClaims or ScopeFromContext.
type AccountScope struct {
	id string
}

// AccountID returns the tenant id from validated claims.
func (s AccountScope) AccountID() string {
	return s.id
}

// ScopeFromClaims returns a scope for c.AccountID. ok is false when c
// is nil or the account id is empty.
func ScopeFromClaims(c *Claims) (AccountScope, bool) {
	if c == nil || c.AccountID == "" {
		return AccountScope{}, false
	}
	return AccountScope{id: c.AccountID}, true
}

// ScopeFromContext returns a scope from claims stored by RequireLogin.
func ScopeFromContext(ctx context.Context) (AccountScope, bool) {
	c, ok := ClaimsFromContext(ctx)
	if !ok {
		return AccountScope{}, false
	}
	return ScopeFromClaims(c)
}
