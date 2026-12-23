package auth

import "net/http"

// hstsHeader is one year with includeSubDomains. Production hosts set
// OriginConfig.EnableHSTS (and Config.EnableHSTS) because
// CrossOriginProtection depends on HTTPS.
const hstsHeader = "max-age=31536000; includeSubDomains"

// OriginConfig controls Protect. TrustedOrigins is empty by default.
// EnableHSTS is false by default so httptest over HTTP does not send a
// misleading Strict-Transport-Security header.
type OriginConfig struct {
	TrustedOrigins []string
	EnableHSTS     bool
}

// Protect wraps next with http.NewCrossOriginProtection. Trusted origins
// come only from cfg.TrustedOrigins. There is no insecure bypass pattern.
// Protect panics if a TrustedOrigins entry is not a valid origin
// (scheme://host[:port] with no path), so the process does not start with
// a half-configured wrapper.
//
// When EnableHSTS is true, every response, including 403 rejections,
// includes Strict-Transport-Security.
func Protect(next http.Handler, cfg OriginConfig) http.Handler {
	cop := http.NewCrossOriginProtection()
	for _, origin := range cfg.TrustedOrigins {
		if err := cop.AddTrustedOrigin(origin); err != nil {
			panic("auth: trusted origin " + origin + ": " + err.Error())
		}
	}
	inner := cop.Handler(next)
	if !cfg.EnableHSTS {
		return inner
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", hstsHeader)
		inner.ServeHTTP(w, r)
	})
}
