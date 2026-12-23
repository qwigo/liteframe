package auth

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	testIssuer = "https://liteframe.example"
	sessionTyp = "session+jwt"
	boundTyp   = "session-bound+jwt"
)

func decodeJWTPart(t *testing.T, token string, index int) []byte {
	t.Helper()
	parts := strings.Split(token, ".")
	if index < 0 || index >= len(parts) {
		t.Fatalf("token has %d parts, want index %d", len(parts), index)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[index])
	if err != nil {
		t.Fatalf("decode JWT part %d: %v", index, err)
	}
	return raw
}

func testClaims() Claims {
	return Claims{
		AccountID:  "acct_1",
		UserID:     "user_1",
		SessionID:  "sess_1",
		RotationID: "rid_1",
	}
}

func mustService(t *testing.T, clock Clock) *TokenService {
	t.Helper()
	cfg := validConfig(t)
	cfg.Clock = clock
	svc, err := NewTokenService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestSignValidateRoundTrip(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	svc := mustService(t, clock)

	in := testClaims()
	token, err := svc.Sign(sessionTyp, in)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if token == "" {
		t.Fatal("Sign() token is empty")
	}

	got, err := svc.Validate(token, sessionTyp)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if got == nil {
		t.Fatal("Validate() claims = nil")
	}
	if got.AccountID != in.AccountID || got.UserID != in.UserID ||
		got.SessionID != in.SessionID || got.RotationID != in.RotationID {
		t.Fatalf("Validate() claims = %+v, want IDs acct_1/user_1/sess_1/rid_1", got)
	}

	var header map[string]any
	if err := json.Unmarshal(decodeJWTPart(t, token, 0), &header); err != nil {
		t.Fatal(err)
	}
	if len(header) != 3 {
		t.Fatalf("header keys = %v, want exactly alg, typ, kid", header)
	}
	if header["alg"] != "HS256" {
		t.Fatalf("alg = %v, want HS256", header["alg"])
	}
	if header["typ"] != sessionTyp {
		t.Fatalf("typ = %v, want %s", header["typ"], sessionTyp)
	}
	if header["kid"] != svc.activeKID {
		t.Fatalf("kid = %v, want %s", header["kid"], svc.activeKID)
	}

	var payload map[string]json.RawMessage
	if err := json.Unmarshal(decodeJWTPart(t, token, 1), &payload); err != nil {
		t.Fatal(err)
	}
	if string(payload["aud"]) != `"acct_1"` {
		t.Fatalf("payload aud = %s, want JSON string \"acct_1\"", payload["aud"])
	}
}

func TestSignArbitraryHelperAcceptedWhenCorrect(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	svc := mustService(t, clock)
	key := svc.keys[svc.activeKID]
	token := signArbitrary(t, key, standardHeader(sessionTyp, svc.activeKID), standardClaims(t0.Unix(), nil))
	got, err := svc.Validate(token, sessionTyp)
	if err != nil {
		t.Fatalf("Validate() error = %v, helper output should be accepted", err)
	}
	if got == nil || got.AccountID != "acct_1" || got.UserID != "user_1" ||
		got.SessionID != "sess_1" || got.RotationID != "rid_1" {
		t.Fatalf("Validate() claims = %+v, want test IDs", got)
	}
}
