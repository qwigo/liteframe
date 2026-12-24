package auth

import (
	"context"
	"testing"
)

func TestClaimsFromContextRoundTrip(t *testing.T) {
	c := &Claims{AccountID: "acct_1", UserID: "user_1"}
	ctx := withClaims(context.Background(), c)
	got, ok := ClaimsFromContext(ctx)
	if !ok {
		t.Fatal("ClaimsFromContext ok = false, want true")
	}
	if got != c {
		t.Fatalf("ClaimsFromContext pointer = %p, want %p", got, c)
	}
}

func TestClaimsFromContextMissing(t *testing.T) {
	got, ok := ClaimsFromContext(context.Background())
	if ok {
		t.Fatal("ClaimsFromContext ok = true, want false")
	}
	if got != nil {
		t.Fatalf("ClaimsFromContext claims = %#v, want nil", got)
	}
}

func TestSessionFromContextRoundTrip(t *testing.T) {
	s := &Session{PublicID: "pub_1", AccountID: "acct_1", UserID: "user_1"}
	ctx := withSession(context.Background(), s)
	got, ok := SessionFromContext(ctx)
	if !ok {
		t.Fatal("SessionFromContext ok = false, want true")
	}
	if got != s {
		t.Fatalf("SessionFromContext pointer = %p, want %p", got, s)
	}
}

func TestSessionFromContextMissing(t *testing.T) {
	got, ok := SessionFromContext(context.Background())
	if ok {
		t.Fatal("SessionFromContext ok = true, want false")
	}
	if got != nil {
		t.Fatalf("SessionFromContext session = %#v, want nil", got)
	}
}
