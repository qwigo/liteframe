package auth

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMemoryInvitationConsumeRequiresBoundFlow(t *testing.T) {
	ctx := context.Background()
	inv := NewMemoryInvitationStore(nil)
	token := inv.Issue("acct_1", "user_1", time.Hour, "")
	_, _, err := inv.Consume(ctx, token, "some-other-browser-flow")
	if !errors.Is(err, ErrInvitationInvalid) {
		t.Fatalf("Consume unbound invitation err = %v, want ErrInvitationInvalid", err)
	}
	if err := inv.BindFlow(token, "flow-tx-1"); err != nil {
		t.Fatal(err)
	}
	_, _, err = inv.Consume(ctx, token, "some-other-browser-flow")
	if !errors.Is(err, ErrInvitationInvalid) {
		t.Fatalf("Consume wrong flow err = %v, want ErrInvitationInvalid", err)
	}
	acct, user, err := inv.Consume(ctx, token, "flow-tx-1")
	if err != nil || acct != "acct_1" || user != "user_1" {
		t.Fatalf("Consume bound invitation = %s %s %v", acct, user, err)
	}
}

func TestFindUnknownReturnsNotLinked(t *testing.T) {
	ctx := context.Background()
	ids := NewMemoryIdentity()
	_, _, err := ids.Find(ctx, "https://accounts.google.com", "sub-unknown")
	if !errors.Is(err, ErrIdentityNotLinked) {
		t.Fatalf("Find unknown error = %v, want ErrIdentityNotLinked", err)
	}
}

func TestLinkThenFindSameAccountUser(t *testing.T) {
	ctx := context.Background()
	ids := NewMemoryIdentity()
	const iss = "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0"
	const sub = "oid-subject-1"
	if err := ids.Link(ctx, "acct_1", "user_1", iss, sub); err != nil {
		t.Fatal(err)
	}
	accountID, userID, err := ids.Find(ctx, iss, sub)
	if err != nil {
		t.Fatal(err)
	}
	if accountID != "acct_1" || userID != "user_1" {
		t.Fatalf("Find = %q, %q; want acct_1, user_1", accountID, userID)
	}
}

func TestFindUsesIssuerAndSubjectOnly(t *testing.T) {
	ctx := context.Background()
	ids := NewMemoryIdentity()
	const iss = "https://accounts.google.com"
	if err := ids.Link(ctx, "acct_1", "user_1", iss, "victim-sub"); err != nil {
		t.Fatal(err)
	}
	_, _, err := ids.Find(ctx, iss, "attacker-sub")
	if !errors.Is(err, ErrIdentityNotLinked) {
		t.Fatalf("Find different sub error = %v, want ErrIdentityNotLinked", err)
	}
	_, _, err = ids.Find(ctx, "https://other.example", "victim-sub")
	if !errors.Is(err, ErrIdentityNotLinked) {
		t.Fatalf("Find different iss error = %v, want ErrIdentityNotLinked", err)
	}
}

func TestLinkUniqueOnIssuerSubject(t *testing.T) {
	ctx := context.Background()
	ids := NewMemoryIdentity()
	const iss = "https://accounts.google.com"
	const sub = "same-sub"
	if err := ids.Link(ctx, "acct_1", "user_1", iss, sub); err != nil {
		t.Fatal(err)
	}
	if err := ids.Link(ctx, "acct_1", "user_1", iss, sub); err != nil {
		t.Fatalf("idempotent Link error = %v", err)
	}
	if err := ids.Link(ctx, "acct_2", "user_2", iss, sub); !errors.Is(err, ErrIdentityExists) {
		t.Fatalf("Link other principal error = %v, want ErrIdentityExists", err)
	}
}

func TestIdentityTypesHaveNoEmailField(t *testing.T) {
	types := []reflect.Type{
		reflect.TypeOf(identityKey{}),
		reflect.TypeOf(identityRecord{}),
		reflect.TypeOf(MemoryIdentity{}),
	}
	for _, typ := range types {
		for i := 0; i < typ.NumField(); i++ {
			name := typ.Field(i).Name
			if strings.EqualFold(name, "Email") {
				t.Errorf("%s has Email field", typ.Name())
			}
		}
	}
}

func TestIdentitySourceHasNoEmailIdentifiers(t *testing.T) {
	data, err := os.ReadFile("identity.go")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ToLower(string(data))
	for _, word := range []string{"email", "preferred_username", "userprincipalname", "mail"} {
		if strings.Contains(src, word) {
			t.Errorf("identity.go contains %q", word)
		}
	}
}
