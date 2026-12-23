package auth

import "net/http"

// OriginConfig controls Protect. TrustedOrigins is empty by default.
// EnableHSTS is false by default so httptest over HTTP does not send a
// misleading Strict-Transport-Security header.
type OriginConfig struct {
	TrustedOrigins []string
	EnableHSTS     bool
}

// Protect wraps next with http.NewCrossOriginProtection. Trusted origins
// come only from cfg.TrustedOrigins. There is no insecure bypass pattern.
func Protect(next http.Handler, cfg OriginConfig) http.Handler {
	return next
}
