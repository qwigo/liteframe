package auth

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestOAuthEmailLookalikeDoesNotSignIn(t *testing.T) {
	e := newOAuthEnv(t)
	if err := e.ids.Link(context.Background(), "acct_1", "user_1", e.fake.Issuer(), "victim-sub"); err != nil {
		t.Fatal(err)
	}
	e.fake.setSubject("attacker-sub")
	e.fake.setEmail("victim@x")
	rec := e.finishOAuth("google", "")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Path != "/login" {
		t.Fatalf("path = %q, want /login", loc.Path)
	}
	if loc.Query().Get("error") != OAuthNotLinkedMessage {
		t.Fatalf("error = %q, want not-linked message", loc.Query().Get("error"))
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" && c.MaxAge >= 0 {
			if _, err := e.a.Tokens.Validate(c.Value, TokenTypeSession); err == nil {
				t.Fatal("lookalike identity created a session")
			}
		}
	}
}

func TestOAuthFindCallDoesNotUseEmail(t *testing.T) {
	data, err := os.ReadFile("oauth.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	if !strings.Contains(src, "Find(r.Context(), idt.Issuer, idt.Subject)") {
		t.Fatal("callback must Find by ID token issuer and subject")
	}
	if strings.Contains(strings.ToLower(src), "find(") && strings.Contains(strings.ToLower(src), "email") {
		if strings.Contains(src, "Find(") && strings.Contains(src, "email") {
			for _, line := range strings.Split(src, "\n") {
				l := strings.ToLower(line)
				if strings.Contains(l, "find(") && strings.Contains(l, "email") {
					t.Fatalf("Find must not use email: %s", line)
				}
			}
		}
	}
}
