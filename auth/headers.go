package auth

import (
	"bufio"
	"errors"
	"net"
	"net/http"
)

var errHijackUnsupported = errors.New("auth: hijack not supported")

// ContentSecurityPolicy is the spec §14 CSP. Hosts must not loosen
// script-src or style-src, and must not add script nonces (HTMX can
// copy nonces onto injected markup).
const ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"

var securityHeaderValues = map[string]string{
	"Content-Security-Policy":      ContentSecurityPolicy,
	"X-Content-Type-Options":       "nosniff",
	"Referrer-Policy":              "same-origin",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
}

// SecurityHeaders wraps next and sets script-injection protection
// headers on every response, including login and logout. A later
// handler cannot replace these values: they are re-applied on write.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pw := &pinnedHeaderWriter{ResponseWriter: w, pinned: securityHeaderValues}
		pw.apply()
		var out http.ResponseWriter = pw
		if _, ok := w.(http.Hijacker); ok {
			out = &pinnedHijackWriter{pinnedHeaderWriter: pw}
		}
		next.ServeHTTP(out, r)
		pw.apply()
	})
}

type pinnedHeaderWriter struct {
	http.ResponseWriter
	pinned map[string]string
}

func (w *pinnedHeaderWriter) Header() http.Header {
	return w.ResponseWriter.Header()
}

func (w *pinnedHeaderWriter) WriteHeader(code int) {
	w.apply()
	w.ResponseWriter.WriteHeader(code)
}

func (w *pinnedHeaderWriter) Write(b []byte) (int, error) {
	w.apply()
	return w.ResponseWriter.Write(b)
}

func (w *pinnedHeaderWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *pinnedHeaderWriter) Flush() {
	w.apply()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *pinnedHeaderWriter) apply() {
	h := w.ResponseWriter.Header()
	for k, v := range w.pinned {
		h.Set(k, v)
	}
}

// pinnedHijackWriter is used when the underlying writer is an http.Hijacker
// so WebSocket (and similar) handlers still type-assert successfully.
type pinnedHijackWriter struct {
	*pinnedHeaderWriter
}

func (w *pinnedHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.apply()
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errHijackUnsupported
	}
	return h.Hijack()
}

// HTMXConfigJSON is the HTMX 2 settings object the spec requires.
const HTMXConfigJSON = `{"selfRequestsOnly":true,"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,"historyCacheSize":0,"refreshOnHistoryMiss":true}`

// HTMXConfigMeta returns a <meta name="htmx-config"> tag for the host
// base layout. The JSON is a library constant, not user content. Copy
// the string into the layout HTML; do not interpolate it through
// html/template's default escaping (that would turn the tag into text).
// Do not pass user-supplied HTML through template.HTML.
func HTMXConfigMeta() string {
	return `<meta name="htmx-config" content='` + HTMXConfigJSON + `'>`
}
