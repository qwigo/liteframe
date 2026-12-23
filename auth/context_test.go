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
