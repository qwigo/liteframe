package auth

import (
	"encoding/json"
	"net/http"
)

// ContentSecurityPolicy is the spec §14 CSP. Hosts must not loosen
// script-src or style-src, and must not add script nonces (HTMX can
// copy nonces onto injected markup).
const ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"

// SecurityHeaders wraps next and sets script-injection protection
// headers on every response, including login and logout.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// htmxConfig is the HTMX 2 settings the spec requires. Hosts include
// HTMXConfigMeta in the base layout as a static snippet.
type htmxConfig struct {
	SelfRequestsOnly       bool `json:"selfRequestsOnly"`
	AllowEval              bool `json:"allowEval"`
	AllowScriptTags        bool `json:"allowScriptTags"`
	IncludeIndicatorStyles bool `json:"includeIndicatorStyles"`
	HistoryCacheSize       int  `json:"historyCacheSize"`
	RefreshOnHistoryMiss   bool `json:"refreshOnHistoryMiss"`
}

// HTMXConfigMeta returns a <meta name="htmx-config"> tag for the host
// base layout. The JSON is a library constant, not user content. Hosts
// should write the string into the layout as a static include. Do not
// pass user-supplied HTML through template.HTML.
func HTMXConfigMeta() string {
	raw, _ := json.Marshal(htmxConfig{
		SelfRequestsOnly:       true,
		AllowEval:              false,
		AllowScriptTags:        false,
		IncludeIndicatorStyles: false,
		HistoryCacheSize:       0,
		RefreshOnHistoryMiss:   true,
	})
	return `<meta name="htmx-config" content='` + string(raw) + `'>`
}
