package auth

import (
	"fmt"
	"net/http"
)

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

// OriginConfig returns the Protect settings from Config. Protect does not
// read Config itself; hosts must pass this value (or an OriginConfig they
// build) into Protect.
func (c Config) OriginConfig() OriginConfig {
	origins := c.TrustedOrigins
	if origins != nil {
		origins = append([]string(nil), origins...)
	}
	return OriginConfig{
		TrustedOrigins: origins,
		EnableHSTS:     c.EnableHSTS,
	}
}

// Protect wraps next with http.NewCrossOriginProtection and SecurityHeaders.
// Trusted origins come only from cfg.TrustedOrigins. There is no insecure
// bypass pattern. An invalid TrustedOrigins entry returns an error so the
// process does not start with a half-configured wrapper.
//
// SecurityHeaders runs outside CrossOriginProtection so CSP and related
// headers are present on every response, including 403 rejections.
// When EnableHSTS is true, every response, including 403 rejections,
// also includes Strict-Transport-Security.
func Protect(next http.Handler, cfg OriginConfig) (http.Handler, error) {
	cop := http.NewCrossOriginProtection()
	for _, origin := range cfg.TrustedOrigins {
		if err := cop.AddTrustedOrigin(origin); err != nil {
			return nil, fmt.Errorf("auth: trusted origin %q: %w", origin, err)
		}
	}
	inner := SecurityHeaders(cop.Handler(next))
	if !cfg.EnableHSTS {
		return inner, nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", hstsHeader)
		inner.ServeHTTP(w, r)
	}), nil
}
