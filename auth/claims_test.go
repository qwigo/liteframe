package auth

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestClaimsJSONAudIsStringNotArray(t *testing.T) {
	c := Claims{AccountID: "acct_1"}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	aud, ok := obj["aud"]
	if !ok {
		t.Fatalf("JSON missing aud: %s", raw)
	}
	if string(aud) != `"acct_1"` {
		t.Fatalf("aud JSON = %s, want \"acct_1\" as a string (not an array)", aud)
	}
}

func TestClaimsGetAudience(t *testing.T) {
	c := Claims{AccountID: "acct_1"}
	aud, err := c.GetAudience()
	if err != nil {
		t.Fatal(err)
	}
	want := jwt.ClaimStrings{"acct_1"}
	if !reflect.DeepEqual(aud, want) {
		t.Fatalf("GetAudience() = %#v, want %#v", aud, want)
	}
}

func TestClaimsGetNotBeforeIsNil(t *testing.T) {
	c := Claims{AccountID: "acct_1"}
	nbf, err := c.GetNotBefore()
	if err != nil {
		t.Fatalf("GetNotBefore() error = %v, want nil", err)
	}
	if nbf != nil {
		t.Fatalf("GetNotBefore() = %v, want nil", nbf)
	}
}

func TestClaimsDoesNotEmbedRegisteredClaims(t *testing.T) {
	typ := reflect.TypeOf(Claims{})
	reg := reflect.TypeOf(jwt.RegisteredClaims{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Anonymous && f.Type == reg {
			t.Fatal("Claims must not embed jwt.RegisteredClaims")
		}
	}
}
