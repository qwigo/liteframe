package auth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type countingNotifier struct {
	reuse   atomic.Int32
	signin  atomic.Int32
	failErr error
}

func (n *countingNotifier) NewSignIn(context.Context, string, string, EventMeta) error {
	n.signin.Add(1)
	return n.failErr
}
func (n *countingNotifier) ReuseDetected(context.Context, string, string, EventMeta) error {
	n.reuse.Add(1)
	return n.failErr
}
func (n *countingNotifier) PasswordOrEmailChanged(context.Context, string, string, EventMeta) error {
	return n.failErr
}
func (n *countingNotifier) ProviderLinked(context.Context, string, string, EventMeta) error {
	return n.failErr
}

func TestNotifierReuseAndErrorDoesNotChangeStatus(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	n := &countingNotifier{failErr: errors.New("smtp down")}
	a.Notifier = n
	a.Logf = func(string, ...any) {}

	plain, rec, err := store.Create(context.Background(), CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Tokens.Sign(TokenTypeSession, Claims{
		AccountID:  rec.AccountID,
		UserID:     rec.UserID,
		SessionID:  plain,
		RotationID: "stolen-old",
	})
	if err != nil {
		t.Fatal(err)
	}

	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler called")
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.RemoteAddr = "192.0.2.9:1234"
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	recw := httptest.NewRecorder()
	h.ServeHTTP(recw, req)
	if recw.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 (notifier error must not change status)", recw.Code)
	}
	if n.reuse.Load() != 1 {
		t.Fatalf("ReuseDetected calls = %d, want 1", n.reuse.Load())
	}
}

func TestNotifierErrorDoesNotBlockLogin(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, _ := testAuth(t, clock)
	n := &countingNotifier{failErr: errors.New("smtp down")}
	a.Notifier = n
	a.Logf = func(string, ...any) {}
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}

	req := loginRequest("/", "user@example.test", "pw")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if n.signin.Load() != 1 {
		t.Fatalf("NewSignIn calls = %d, want 1", n.signin.Load())
	}
}

func TestMultiNotifierAndFunc(t *testing.T) {
	var events []NotifyEvent
	fn := NotifierFunc(func(ctx context.Context, event NotifyEvent, accountID, userID string, meta EventMeta) error {
		events = append(events, event)
		return nil
	})
	n := MultiNotifier{fn, NopNotifier{}}
	if err := n.ReuseDetected(context.Background(), "acct", "user", EventMeta{}); err != nil {
		t.Fatal(err)
	}
	if err := n.NewSignIn(context.Background(), "acct", "user", EventMeta{}); err != nil {
		t.Fatal(err)
	}
	if err := n.PasswordOrEmailChanged(context.Background(), "acct", "user", EventMeta{}); err != nil {
		t.Fatal(err)
	}
	if err := n.ProviderLinked(context.Background(), "acct", "user", EventMeta{}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 4 {
		t.Fatalf("events = %v, want 4", events)
	}
}

func TestReuseLogOmitsSecretsAndStripsControlChars(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	var buf bytes.Buffer
	a.Logger = slog.New(slog.NewTextHandler(&buf, nil))

	plain, rec, err := store.Create(context.Background(), CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Tokens.Sign(TokenTypeSession, Claims{
		AccountID:  rec.AccountID,
		UserID:     rec.UserID,
		SessionID:  plain,
		RotationID: "stolen-old",
	})
	if err != nil {
		t.Fatal(err)
	}

	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.RemoteAddr = "192.0.2.9:1234"
	req.Header.Set("User-Agent", "Mozilla/5.0\nINJECTED-LINE Chrome/120.0")
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	recw := httptest.NewRecorder()
	h.ServeHTTP(recw, req)

	out := buf.String()
	if !strings.Contains(out, "event=reuse") && !strings.Contains(out, `event=reuse`) {
		// slog text handler quotes values; accept either form
		if !strings.Contains(out, "reuse") {
			t.Fatalf("log missing reuse event: %s", out)
		}
	}
	if !strings.Contains(out, "acct_1") || !strings.Contains(out, "user_1") {
		t.Fatalf("log missing account/user: %s", out)
	}
	if !strings.Contains(out, "192.0.2.9") {
		t.Fatalf("log missing addr: %s", out)
	}
	if strings.Contains(out, token) || strings.Contains(out, plain) {
		t.Fatalf("log leaked cookie or session ID: %s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "INJECTED-LINE Chrome/120.0" || strings.TrimSpace(line) == "INJECTED-LINE" {
			t.Fatalf("UA newline injected a log line: %q", line)
		}
	}
}
