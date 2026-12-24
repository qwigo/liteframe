package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

func FuzzValidate(f *testing.F) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	svc, err := NewTokenService(Config{
		Issuer:    testIssuer,
		Keys:      map[string]string{"k1": base64.StdEncoding.EncodeToString(raw)},
		ActiveKID: "k1",
		Clock:     RealClock{},
	})
	if err != nil {
		f.Fatal(err)
	}
	valid, err := svc.Sign(TokenTypeSession, testClaims())
	if err != nil {
		f.Fatal(err)
	}

	f.Add("")
	f.Add("a.b.c")
	f.Add(strings.Repeat("a", 4097))
	f.Add(valid)
	f.Add(strings.Repeat(".", 4000))

	f.Fuzz(func(t *testing.T, in string) {
		claims, err := svc.Validate(in, TokenTypeSession)
		if err != nil && claims != nil {
			t.Fatalf("Validate must return nil claims with an error")
		}
		if err == nil && claims == nil {
			t.Fatal("Validate must return claims when err is nil")
		}
	})
}
