package auth

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityLoggerStripsControlChars(t *testing.T) {
	var buf bytes.Buffer
	l := &SecurityLogger{Logger: slog.New(slog.NewTextHandler(&buf, nil))}
	l.Event(EventReuse, "acct\n_x", "user\n_y", "203.0.113.5\nINJECT", "Mozilla\nINJECTED")
	out := buf.String()
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "INJECT" || trim == "INJECTED" || trim == "_x" || trim == "_y" {
			t.Fatalf("control chars injected a log line: %q", line)
		}
	}
}

func TestSecurityEventFields(t *testing.T) {
	a, _ := testAuth(t, nil)
	var buf bytes.Buffer
	a.Logger = slog.New(slog.NewTextHandler(&buf, nil))
	req := httptest.NewRequest(http.MethodPost, "https://example.test/login", nil)
	req.RemoteAddr = "203.0.113.5:9999"
	req.Header.Set("User-Agent", "Firefox/1.0")
	a.logSecurity(req, EventSignInFailure, "acct_9", "user_9")
	out := buf.String()
	for _, want := range []string{"signin_failure", "acct_9", "user_9", "203.0.113.5"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log %q missing %q", out, want)
		}
	}
}
