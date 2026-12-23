package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"testing"
)

// signArbitrary builds a compact JWT with the given header and claims using
// HMAC over the real key. It exists so rejection tests exercise Validate
// against tokens that are well-formed except for the fault under test.
func signArbitrary(t *testing.T, key []byte, header map[string]any, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(hb) + "." + enc.EncodeToString(cb)
	alg, _ := header["alg"].(string)
	var sig []byte
	switch alg {
	case "HS256":
		sig = hmacSum(sha256.New, key, signing)
	case "HS512":
		sig = hmacSum(sha512.New, key, signing)
	case "none", "":
		sig = nil
	default:
		t.Fatalf("signArbitrary: unsupported alg %q", alg)
	}
	return signing + "." + enc.EncodeToString(sig)
}

func hmacSum(h func() hash.Hash, key []byte, signing string) []byte {
	mac := hmac.New(h, key)
	_, _ = mac.Write([]byte(signing))
	return mac.Sum(nil)
}

func standardHeader(typ, kid string) map[string]any {
	return map[string]any{
		"alg": "HS256",
		"typ": typ,
		"kid": kid,
	}
}

func standardClaims(nowUnix int64, extra map[string]any) map[string]any {
	c := map[string]any{
		"aud": "acct_1",
		"sub": "user_1",
		"sid": "sess_1",
		"rid": "rid_1",
		"iss": testIssuer,
		"iat": nowUnix,
		"exp": nowUnix + int64((12 * 3600)),
	}
	for k, v := range extra {
		if v == nil {
			delete(c, k)
			continue
		}
		c[k] = v
	}
	return c
}
