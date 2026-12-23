package auth_test

import (
	"reflect"
	"testing"

	"github.com/qwigo/liteframe/auth"
)

// External packages cannot construct a scope for another tenant without
// going through claims. This does not compile:
//
//	_ = auth.AccountScope{ID: "acct_other"}
//	_ = auth.AccountScope{id: "acct_other"}
func TestAccountScopeExternalAPI(t *testing.T) {
	typ := reflect.TypeOf(auth.AccountScope{})
	if typ.NumMethod() != 1 || typ.Method(0).Name != "AccountID" {
		var names []string
		for i := 0; i < typ.NumMethod(); i++ {
			names = append(names, typ.Method(i).Name)
		}
		t.Fatalf("exported methods = %v, want [AccountID]", names)
	}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.PkgPath == "" {
			t.Fatalf("exported field %s; AccountScope id must be unexported", f.Name)
		}
	}

	c := &auth.Claims{AccountID: "acct_1", UserID: "user_1"}
	scope, ok := auth.ScopeFromClaims(c)
	if !ok {
		t.Fatal("ScopeFromClaims(valid) ok = false")
	}
	if scope.AccountID() != "acct_1" {
		t.Fatalf("AccountID() = %q, want acct_1", scope.AccountID())
	}
}
