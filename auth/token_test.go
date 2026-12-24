package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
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

func TestSignKeepsExplicitExpiry(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	svc := mustService(t, clock)

	originalExp := t0.Add(3 * time.Hour)
	in := testClaims()
	in.ExpiresAt = jwt.NewNumericDate(originalExp)
	clock.Advance(10 * time.Minute)
	token, err := svc.Sign(sessionTyp, in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Validate(token, sessionTyp)
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Time.Equal(originalExp) {
		t.Fatalf("exp = %v, want original %v", got.ExpiresAt, originalExp)
	}
	if got.IssuedAt == nil || !got.IssuedAt.Time.Equal(clock.Now()) {
		t.Fatalf("iat = %v, want %v", got.IssuedAt, clock.Now())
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

func mustTwoKeyService(t *testing.T, clock Clock) *TokenService {
	t.Helper()
	cfg := validConfig(t)
	cfg.Clock = clock
	cfg.Keys["k2"] = highVarietyKey(t)
	svc, err := NewTokenService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func assertInvalidToken(t *testing.T, claims *Claims, err error) {
	t.Helper()
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want ErrInvalidToken", err)
	}
	if claims != nil {
		t.Fatalf("claims = %+v, want nil", claims)
	}
}

func tweakSignatureSameBytes(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[2] == "" {
		t.Fatalf("need a signed token, got %q", token)
	}
	sig := parts[2]
	last := sig[len(sig)-1]
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	idx := strings.IndexByte(alphabet, last)
	if idx < 0 {
		t.Fatalf("last signature character %q is not base64url", last)
	}
	alt := alphabet[idx^1]
	tweaked := sig[:len(sig)-1] + string(alt)
	orig, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	same, err := base64.RawURLEncoding.DecodeString(tweaked)
	if err != nil {
		t.Fatal(err)
	}
	if string(orig) != string(same) {
		t.Fatalf("tweak did not preserve decoded signature bytes")
	}
	return parts[0] + "." + parts[1] + "." + tweaked
}

func TestValidateRejects(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	svc := mustTwoKeyService(t, clock)
	key := svc.keys[svc.activeKID]
	otherKey := svc.keys["k2"]
	now := t0.Unix()
	hdr := standardHeader(sessionTyp, svc.activeKID)
	good := signArbitrary(t, key, hdr, standardClaims(now, nil))

	altered := func() string {
		parts := strings.Split(good, ".")
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		payload["sub"] = "user_2"
		rewritten, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		parts[1] = base64.RawURLEncoding.EncodeToString(rewritten)
		return strings.Join(parts, ".")
	}()

	lf := func() string {
		parts := strings.Split(good, ".")
		h := parts[0]
		return h[:1] + "\n" + h[1:] + "." + parts[1] + "." + parts[2]
	}()

	cases := []struct {
		name  string
		token string
		typ   string
	}{
		{name: "expired", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"iat": now - 3600, "exp": now - 60})), typ: sessionTyp},
		{name: "wrong key", token: signArbitrary(t, otherKey, hdr, standardClaims(now, nil)), typ: sessionTyp},
		{name: "altered payload", token: altered, typ: sessionTyp},
		{name: "wrong issuer", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"iss": "https://other.example"})), typ: sessionTyp},
		{name: "iat more than 30s in the future", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"iat": now + 31})), typ: sessionTyp},
		{name: "missing exp", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"exp": nil})), typ: sessionTyp},
		{name: "missing iat", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"iat": nil})), typ: sessionTyp},
		{name: "empty aud", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"aud": ""})), typ: sessionTyp},
		{name: "empty sub", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"sub": ""})), typ: sessionTyp},
		{name: "empty sid", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"sid": ""})), typ: sessionTyp},
		{name: "empty rid", token: signArbitrary(t, key, hdr, standardClaims(now, map[string]any{"rid": ""})), typ: sessionTyp},
		{name: "HS512 with correct key", token: signArbitrary(t, key, map[string]any{"alg": "HS512", "typ": sessionTyp, "kid": svc.activeKID}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "alg none", token: signArbitrary(t, key, map[string]any{"alg": "none", "typ": sessionTyp, "kid": svc.activeKID}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "typ missing", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "kid": svc.activeKID}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "typ JWT", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "typ": "JWT", "kid": svc.activeKID}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "typ session-bound+jwt", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "typ": boundTyp, "kid": svc.activeKID}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "typ session+jwt expected bound", token: good, typ: boundTyp},
		{name: "crit header", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "typ": sessionTyp, "kid": svc.activeKID, "crit": []string{"exp"}}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "kid missing", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "typ": sessionTyp}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "kid unknown", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "typ": sessionTyp, "kid": "unknown"}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "kid numeric", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "typ": sessionTyp, "kid": 1}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "kid path", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "typ": sessionTyp, "kid": "../../dev/null"}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "kid other valid key", token: signArbitrary(t, key, map[string]any{"alg": "HS256", "typ": sessionTyp, "kid": "k2"}, standardClaims(now, nil)), typ: sessionTyp},
		{name: "signature last character same-bytes tweak", token: tweakSignatureSameBytes(t, good), typ: sessionTyp},
		{name: "line feed inside a segment", token: lf, typ: sessionTyp},
		{name: "4097 bytes", token: strings.Repeat("a", 4097), typ: sessionTyp},
		{name: "4000 dots", token: strings.Repeat(".", 4000), typ: sessionTyp},
		{name: "empty string", token: "", typ: sessionTyp},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := svc.Validate(tc.token, tc.typ)
			assertInvalidToken(t, claims, err)
		})
	}
}

func TestValidateRejectsOversizedSignedToken(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	svc := mustService(t, clock)
	c := testClaims()
	c.SessionID = strings.Repeat("s", 5000)
	token, err := svc.Sign(sessionTyp, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) <= maxTokenBytes {
		t.Fatalf("token length %d, want > %d so the size limit is exercised", len(token), maxTokenBytes)
	}
	claims, err := svc.Validate(token, sessionTyp)
	assertInvalidToken(t, claims, err)
}

func TestValidateAcceptsIatFiveSecondsInFuture(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	svc := mustService(t, clock)
	key := svc.keys[svc.activeKID]
	now := t0.Unix()
	token := signArbitrary(t, key, standardHeader(sessionTyp, svc.activeKID), standardClaims(now, map[string]any{"iat": now + 5}))
	got, err := svc.Validate(token, sessionTyp)
	if err != nil {
		t.Fatalf("Validate() error = %v, want accept iat 5s in the future", err)
	}
	if got == nil {
		t.Fatal("Validate() claims = nil")
	}

	future := signArbitrary(t, key, standardHeader(sessionTyp, svc.activeKID), standardClaims(now, map[string]any{"iat": now + 31}))
	claims, err := svc.Validate(future, sessionTyp)
	assertInvalidToken(t, claims, err)
}

func TestKeyRotationKeepsOldKeyUntilRemoved(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	k1 := highVarietyKey(t)
	k2 := highVarietyKey(t)

	svcA, err := NewTokenService(Config{
		Issuer:    testIssuer,
		Keys:      map[string]string{"k1": k1},
		ActiveKID: "k1",
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	token, err := svcA.Sign(sessionTyp, testClaims())
	if err != nil {
		t.Fatal(err)
	}

	svcB, err := NewTokenService(Config{
		Issuer:    testIssuer,
		Keys:      map[string]string{"k1": k1, "k2": k2},
		ActiveKID: "k2",
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svcB.Validate(token, sessionTyp)
	if err != nil {
		t.Fatalf("old token should validate while k1 remains: %v", err)
	}
	if got == nil || got.AccountID != "acct_1" {
		t.Fatalf("claims = %+v", got)
	}

	svcC, err := NewTokenService(Config{
		Issuer:    testIssuer,
		Keys:      map[string]string{"k2": k2},
		ActiveKID: "k2",
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := svcC.Validate(token, sessionTyp)
	assertInvalidToken(t, claims, err)

	unknown := signArbitrary(t, svcC.keys["k2"], standardHeader(sessionTyp, "k1"), standardClaims(t0.Unix(), nil))
	claims, err = svcC.Validate(unknown, sessionTyp)
	assertInvalidToken(t, claims, err)
}

func TestConcurrentSignValidate(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	svc := mustService(t, clock)

	const goroutines = 50
	const perG = 50
	errCh := make(chan error, goroutines)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < perG; j++ {
				tok, err := svc.Sign(sessionTyp, testClaims())
				if err != nil {
					errCh <- err
					return
				}
				got, err := svc.Validate(tok, sessionTyp)
				if err != nil {
					errCh <- err
					return
				}
				if got == nil || got.UserID != "user_1" || got.AccountID != "acct_1" {
					errCh <- errors.New("claims mismatch")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestValidateErrorOmitsToken(t *testing.T) {
	svc := mustService(t, RealClock{})
	longToken := "token-marker-" + strings.Repeat("x", 200)
	_, err := svc.Validate(longToken, sessionTyp)
	if err == nil {
		t.Fatal("Validate() error = nil, want error")
	}
	if strings.Contains(err.Error(), longToken) {
		t.Fatalf("error leaked token: %v", err)
	}
}

func TestConfigErrorOmitsKeyMaterial(t *testing.T) {
	marker := "KEYMATERIALMARKER0123456789abc" // 31 bytes, too short
	encoded := base64.StdEncoding.EncodeToString([]byte(marker))
	_, err := NewTokenService(Config{
		Issuer:    testIssuer,
		Keys:      map[string]string{"k1": encoded},
		ActiveKID: "k1",
	})
	if err == nil {
		t.Fatal("NewTokenService() error = nil, want invalid key")
	}
	if strings.Contains(err.Error(), encoded) || strings.Contains(err.Error(), marker) {
		t.Fatalf("construction error leaked key material: %v", err)
	}
}

func TestSignRejectsEmptyIDsAndUnknownType(t *testing.T) {
	svc := mustService(t, RealClock{})
	c := testClaims()
	if _, err := svc.Sign("JWT", c); err == nil {
		t.Fatal("Sign() accepted typ JWT")
	}
	c.AccountID = ""
	if _, err := svc.Sign(sessionTyp, c); err == nil {
		t.Fatal("Sign() accepted empty AccountID")
	}
}

func TestNewTokenServiceTrimsIssuer(t *testing.T) {
	cfg := validConfig(t)
	cfg.Issuer = "  " + testIssuer + "  "
	svc, err := NewTokenService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if svc.issuer != testIssuer {
		t.Fatalf("issuer = %q, want trimmed %q", svc.issuer, testIssuer)
	}
}

func TestValidateErrorOmitsSessionID(t *testing.T) {
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	svc := mustService(t, clock)
	key := svc.keys[svc.activeKID]
	sid := "sess_do_not_log_this_id"
	token := signArbitrary(t, key, standardHeader(sessionTyp, svc.activeKID), standardClaims(t0.Unix(), map[string]any{
		"sid": sid,
		"exp": t0.Unix() - 60,
		"iat": t0.Unix() - 3600,
	}))
	_, err := svc.Validate(token, sessionTyp)
	if err == nil {
		t.Fatal("Validate() error = nil, want expired")
	}
	if strings.Contains(err.Error(), sid) || strings.Contains(err.Error(), token) {
		t.Fatalf("error leaked session id or token: %v", err)
	}
}
