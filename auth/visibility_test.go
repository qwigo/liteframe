package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCoarseUserAgent(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "Chrome on Linux"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0", "Firefox on Windows"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15", "Safari on macOS"},
		{"", ""},
		{"Mozilla/5.0 (Linux) secret\nSet-Cookie: x=1 Chrome/120.0", "Chrome on Linux"},
		{"Chrome on Linux", "Chrome on Linux"},
	}
	for _, tc := range cases {
		got := CoarseUserAgent(tc.in)
		if got != tc.want {
			t.Fatalf("CoarseUserAgent(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, "\n") || strings.Contains(got, "Set-Cookie") {
			t.Fatalf("coarse label leaked raw UA: %q", got)
		}
	}
}

func TestListSessionsFlagsCurrentAndOmitsSessionIDs(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)

	plainCur, recCur, err := store.Create(context.Background(), CreateSession{
		AccountID: "acct_1",
		UserID:    "user_1",
		UserAgent: CoarseUserAgent("Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0.0.0 Safari/537.36"),
	})
	if err != nil {
		t.Fatal(err)
	}
	plainOther, recOther, err := store.Create(context.Background(), CreateSession{
		AccountID: "acct_1",
		UserID:    "user_1",
		UserAgent: CoarseUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"),
	})
	if err != nil {
		t.Fatal(err)
	}

	token, err := a.Tokens.Sign(TokenTypeSession, Claims{
		AccountID:  recCur.AccountID,
		UserID:     recCur.UserID,
		SessionID:  plainCur,
		RotationID: recCur.Rotation.CurrentID,
	})
	if err != nil {
		t.Fatal(err)
	}

	var listed []SessionInfo
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		infos, err := a.ListSessions(r)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		listed = infos
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/sessions", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if len(listed) != 2 {
		t.Fatalf("len = %d, want 2", len(listed))
	}

	var sawCurrent, sawOther bool
	for _, info := range listed {
		switch info.PublicID {
		case recCur.PublicID:
			if !info.Current {
				t.Fatal("current session not flagged")
			}
			sawCurrent = true
		case recOther.PublicID:
			if info.Current {
				t.Fatal("other session flagged as current")
			}
			sawOther = true
		default:
			t.Fatalf("unexpected public ID %q", info.PublicID)
		}
		raw, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		if strings.Contains(s, `"sid"`) || strings.Contains(s, "session_id") {
			t.Fatalf("listing JSON contains sid: %s", s)
		}
		for _, secret := range []string{plainCur, plainOther, recCur.Rotation.CurrentID} {
			if secret != "" && strings.Contains(s, secret) {
				t.Fatalf("listing JSON contains session secret %q: %s", secret, s)
			}
		}
	}
	if !sawCurrent || !sawOther {
		t.Fatal("listing missing a session")
	}

	if err := store.RevokeByPublicID(context.Background(), "acct_1", "user_1", recOther.PublicID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Check(context.Background(), plainOther, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("revoked other Check = %v, want ErrNoSession", err)
	}
	if _, err := store.Check(context.Background(), plainCur, "acct_1", "user_1"); err != nil {
		t.Fatalf("current session Check = %v, want nil", err)
	}
}

func TestRevokeByPublicIDDoesNotRevokeOtherUser(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)
	plainA, _, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_a"})
	if err != nil {
		t.Fatal(err)
	}
	plainB, recB, err := store.Create(ctx, CreateSession{AccountID: "acct_1", UserID: "user_b"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeByPublicID(ctx, "acct_1", "user_a", recB.PublicID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Check(ctx, plainB, "acct_1", "user_b"); err != nil {
		t.Fatalf("B revoked via A's call: %v", err)
	}
	if _, err := store.Check(ctx, plainA, "acct_1", "user_a"); err != nil {
		t.Fatal(err)
	}
}

func TestCompleteLoginStoresCoarseUserAgent(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}
	req := loginRequest("/", "user@example.test", "pw")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0.0.0 Safari/537.36")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	token := rec.Result().Cookies()[0].Value
	claims, err := a.Tokens.Validate(token, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Check(context.Background(), claims.SessionID, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.UserAgent != "Chrome on Linux" {
		t.Fatalf("UserAgent = %q, want Chrome on Linux", got.UserAgent)
	}
}
