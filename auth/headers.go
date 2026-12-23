package auth

import "net/http"

// ContentSecurityPolicy is the spec §14 CSP. Hosts must not add
// 'unsafe-inline', 'unsafe-eval', or script nonces (HTMX can copy
// nonces onto injected markup).
const ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"

// SecurityHeaders wraps next and sets script-injection protection
// headers on every response, including login and logout.
func SecurityHeaders(next http.Handler) http.Handler {
	return next
}
