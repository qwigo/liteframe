package auth

import (
	"context"
	"reflect"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestScopeFromClaimsNil(t *testing.T) {
	if _, ok := ScopeFromClaims(nil); ok {
		t.Fatal("ScopeFromClaims(nil) ok = true, want false")
	}
}

func TestScopeFromClaimsEmptyAccount(t *testing.T) {
	if _, ok := ScopeFromClaims(&Claims{}); ok {
		t.Fatal("ScopeFromClaims(empty) ok = true, want false")
	}
}

func TestScopeFromClaimsAccountID(t *testing.T) {
	c := &Claims{AccountID: "acct_1", UserID: "user_1"}
	scope, ok := ScopeFromClaims(c)
	if !ok {
		t.Fatal("ScopeFromClaims(valid) ok = false, want true")
	}
	if scope.AccountID() != c.AccountID {
		t.Fatalf("AccountID() = %q, want %q", scope.AccountID(), c.AccountID)
	}
}

func TestScopeFromContext(t *testing.T) {
	if _, ok := ScopeFromContext(context.Background()); ok {
		t.Fatal("ScopeFromContext(empty) ok = true, want false")
	}
	c := &Claims{AccountID: "acct_9", UserID: "user_9"}
	ctx := withClaims(context.Background(), c)
	scope, ok := ScopeFromContext(ctx)
	if !ok {
		t.Fatal("ScopeFromContext(claims) ok = false, want true")
	}
	if scope.AccountID() != "acct_9" {
		t.Fatalf("AccountID() = %q, want acct_9", scope.AccountID())
	}
}

func TestAccountScopeIDUnexported(t *testing.T) {
	typ := reflect.TypeOf(AccountScope{})
	f, ok := typ.FieldByName("id")
	if !ok {
		t.Fatal("AccountScope missing field id")
	}
	if f.PkgPath == "" {
		t.Fatal("AccountScope.id must be unexported")
	}
	if _, ok := typ.FieldByName("ID"); ok {
		t.Fatal("AccountScope must not have an exported ID field")
	}
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		r, _ := utf8.DecodeRuneInString(name)
		if unicode.IsUpper(r) {
			t.Fatalf("AccountScope has exported field %s", name)
		}
	}
}
