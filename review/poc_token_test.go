//go:build review

package review

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/qwigo/liteframe/auth"
)

func TestAttempt_ForgeAndAlterToken(t *testing.T) {
	clock := newClock(t)
	a, key := newAuth(t, clock, nil)
	now := clock.Now()
	header := map[string]any{"alg": "HS256", "typ": auth.TokenTypeSession, "kid": "k1"}

	cases := []struct {
		name  string
		token string
	}{
		{
			name: "wrong_key",
			token: compactJWT(t, make([]byte, 32), "HS256", header, sessionClaims(now, nil)),
		},
		{
			name: "alg_none",
			token: compactJWT(t, nil, "none", map[string]any{"alg": "none", "typ": auth.TokenTypeSession, "kid": "k1"}, sessionClaims(now, nil)),
		},
		{
			name: "altered_payload",
			token: func() string {
				plain, tok, _ := issueSession(t, a, "acct_1", "user_1")
				_ = plain
				parts := strings.Split(tok, ".")
				raw, _ := decodeB64URL(parts[1])
				rewritten := strings.Replace(string(raw), "acct_1", "acct_x", 1)
				parts[1] = b64URL([]byte(rewritten))
				return strings.Join(parts, ".")
			}(),
		},
		{
			name:  "empty",
			token: "",
		},
		{
			name:  "oversized",
			token: strings.Repeat("a", 4097),
		},
		{
			name: "typ_jwt",
			token: compactJWT(t, key, "HS256", map[string]any{"alg": "HS256", "typ": "JWT", "kid": "k1"}, sessionClaims(now, nil)),
		},
		{
			name: "missing_typ",
			token: compactJWT(t, key, "HS256", map[string]any{"alg": "HS256", "kid": "k1"}, sessionClaims(now, nil)),
		},
		{
			name: "crit_header",
			token: compactJWT(t, key, "HS256", map[string]any{"alg": "HS256", "typ": auth.TokenTypeSession, "kid": "k1", "crit": []string{"badsig"}}, sessionClaims(now, nil)),
		},
		{
			name: "unknown_kid",
			token: compactJWT(t, key, "HS256", map[string]any{"alg": "HS256", "typ": auth.TokenTypeSession, "kid": "nope"}, sessionClaims(now, nil)),
		},
		{
			name: "path_kid",
			token: compactJWT(t, key, "HS256", map[string]any{"alg": "HS256", "typ": auth.TokenTypeSession, "kid": "../../dev/null"}, sessionClaims(now, nil)),
		},
		{
			name: "empty_aud",
			token: compactJWT(t, key, "HS256", header, sessionClaims(now, map[string]any{"aud": ""})),
		},
		{
			name: "wrong_issuer",
			token: compactJWT(t, key, "HS256", header, sessionClaims(now, map[string]any{"iss": "https://evil.example"})),
		},
		{
			name: "expired",
			token: compactJWT(t, key, "HS256", header, sessionClaims(now.Add(-13*time.Hour), nil)),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := a.Tokens.Validate(tc.token, auth.TokenTypeSession)
			if !errors.Is(err, auth.ErrInvalidToken) {
				t.Fatalf("Validate(%s) err = %v, want ErrInvalidToken", tc.name, err)
			}
			if claims != nil {
				t.Fatalf("Validate(%s) claims = %#v, want nil", tc.name, claims)
			}
			if tc.token != "" && strings.Contains(err.Error(), tc.token) && len(tc.token) > 8 {
				t.Fatalf("error string contains the token for %s", tc.name)
			}
		})
	}
}

func TestAttempt_UseSessionTokenAsBoundType(t *testing.T) {
	a, _ := newAuth(t, nil, nil)
	_, token, _ := issueSession(t, a, "acct_1", "user_1")
	claims, err := a.Tokens.Validate(token, auth.TokenTypeSessionBound)
	if !errors.Is(err, auth.ErrInvalidToken) || claims != nil {
		t.Fatalf("session token as bound: claims=%v err=%v, want ErrInvalidToken and nil claims", claims, err)
	}
	bound, err := a.Tokens.Sign(auth.TokenTypeSessionBound, auth.Claims{
		AccountID: "acct_1", UserID: "user_1", SessionID: "s", RotationID: "r",
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err = a.Tokens.Validate(bound, auth.TokenTypeSession)
	if !errors.Is(err, auth.ErrInvalidToken) || claims != nil {
		t.Fatalf("bound token as session: claims=%v err=%v, want ErrInvalidToken and nil claims", claims, err)
	}
}

func TestAttempt_IatLeeway(t *testing.T) {
	clock := newClock(t)
	a, key := newAuth(t, clock, nil)
	header := map[string]any{"alg": "HS256", "typ": auth.TokenTypeSession, "kid": "k1"}
	okTok := compactJWT(t, key, "HS256", header, sessionClaims(clock.Now().Add(5*time.Second), nil))
	if _, err := a.Tokens.Validate(okTok, auth.TokenTypeSession); err != nil {
		t.Fatalf("iat +5s rejected: %v", err)
	}
	badTok := compactJWT(t, key, "HS256", header, sessionClaims(clock.Now().Add(31*time.Second), nil))
	claims, err := a.Tokens.Validate(badTok, auth.TokenTypeSession)
	if !errors.Is(err, auth.ErrInvalidToken) || claims != nil {
		t.Fatalf("iat +31s accepted: claims=%v err=%v", claims, err)
	}
}

func decodeB64URL(s string) ([]byte, error) {
	return base64RawURL().DecodeString(s)
}

func b64URL(b []byte) string {
	return base64RawURL().EncodeToString(b)
}
