package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/qwigo/liteframe/auth"
)

func scope(t *testing.T, accountID string) auth.AccountScope {
	t.Helper()
	s, ok := auth.ScopeFromClaims(&auth.Claims{AccountID: accountID, UserID: accountID + "-user"})
	if !ok {
		t.Fatalf("ScopeFromClaims(%q) ok = false", accountID)
	}
	return s
}

func TestTenantStoreIsolation(t *testing.T) {
	store := NewTenantStore()
	a := scope(t, "acct_a")
	b := scope(t, "acct_b")

	if _, err := store.Put(a, "doc1", "alpha"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(b, "doc1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B Get(doc1) err = %v, want ErrNotFound", err)
	}
	got, err := store.Get(a, "doc1")
	if err != nil {
		t.Fatalf("A Get(doc1) err = %v", err)
	}
	if got.Body != "alpha" {
		t.Fatalf("A Get(doc1) body = %q, want alpha", got.Body)
	}

	if _, err := store.Put(b, "secret", "bravo"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(a, "secret", "hack"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("A Update(B secret) err = %v, want ErrNotFound", err)
	}
	if err := store.Delete(a, "secret"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("A Delete(B secret) err = %v, want ErrNotFound", err)
	}
	still, err := store.Get(b, "secret")
	if err != nil {
		t.Fatalf("B Get(secret) after A's delete attempt: %v", err)
	}
	if still.Body != "bravo" {
		t.Fatalf("B secret body = %q, want bravo", still.Body)
	}
}

func TestTenantStoreEmptyScopeIsNotFound(t *testing.T) {
	store := NewTenantStore()
	a := scope(t, "acct_a")
	if _, err := store.Put(a, "doc1", "alpha"); err != nil {
		t.Fatal(err)
	}
	zero := auth.AccountScope{}
	if _, err := store.Put(zero, "doc1", "hack"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Put(empty scope) err = %v, want ErrNotFound", err)
	}
	if _, err := store.Get(zero, "doc1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(empty scope) err = %v, want ErrNotFound", err)
	}
	if _, err := store.Update(zero, "doc1", "hack"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Update(empty scope) err = %v, want ErrNotFound", err)
	}
	if err := store.Delete(zero, "doc1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete(empty scope) err = %v, want ErrNotFound", err)
	}
	got, err := store.Get(a, "doc1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Body != "alpha" {
		t.Fatalf("body = %q after empty-scope writes, want alpha", got.Body)
	}
}

func TestTenantStoreSameIDDoesNotLeak(t *testing.T) {
	store := NewTenantStore()
	a := scope(t, "acct_a")
	b := scope(t, "acct_b")
	if _, err := store.Put(a, "doc1", "alpha"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(b, "doc1", "bravo"); err != nil {
		t.Fatal(err)
	}
	gotA, err := store.Get(a, "doc1")
	if err != nil {
		t.Fatal(err)
	}
	gotB, err := store.Get(b, "doc1")
	if err != nil {
		t.Fatal(err)
	}
	if gotA.Body != "alpha" || gotB.Body != "bravo" {
		t.Fatalf("same-id leak: A=%q B=%q", gotA.Body, gotB.Body)
	}
}

func TestTenantHTTPIsolation(t *testing.T) {
	authn, sessions := testExampleAuth(t)
	store := NewTenantStore()
	mux := http.NewServeMux()
	mountDocs(mux, authn, store)

	cookieA := issueExampleSession(t, authn, sessions, "acct_a", "user_a")
	cookieB := issueExampleSession(t, authn, sessions, "acct_b", "user_b")

	put := httptest.NewRequest(http.MethodPut, "https://example.test/docs/doc1", strings.NewReader("alpha"))
	put.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieA})
	putRec := httptest.NewRecorder()
	mux.ServeHTTP(putRec, put)
	if putRec.Code != http.StatusNoContent {
		t.Fatalf("A PUT status = %d, want 204", putRec.Code)
	}

	getB := httptest.NewRequest(http.MethodGet, "https://example.test/docs/doc1", nil)
	getB.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieB})
	recB := httptest.NewRecorder()
	mux.ServeHTTP(recB, getB)
	if recB.Code != http.StatusNotFound {
		t.Fatalf("B GET A-doc status = %d, want 404 (not 403)", recB.Code)
	}

	getA := httptest.NewRequest(http.MethodGet, "https://example.test/docs/doc1", nil)
	getA.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieA})
	recA := httptest.NewRecorder()
	mux.ServeHTTP(recA, getA)
	if recA.Code != http.StatusOK {
		t.Fatalf("A GET status = %d, want 200", recA.Code)
	}
	body, _ := io.ReadAll(recA.Result().Body)
	if string(body) != "alpha" {
		t.Fatalf("A GET body = %q, want alpha", body)
	}

	putB := httptest.NewRequest(http.MethodPut, "https://example.test/docs/secret", strings.NewReader("bravo"))
	putB.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieB})
	putBRec := httptest.NewRecorder()
	mux.ServeHTTP(putBRec, putB)
	if putBRec.Code != http.StatusNoContent {
		t.Fatalf("B PUT secret status = %d, want 204", putBRec.Code)
	}

	patchA := httptest.NewRequest(http.MethodPatch, "https://example.test/docs/secret", strings.NewReader("hack"))
	patchA.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieA})
	patchRec := httptest.NewRecorder()
	mux.ServeHTTP(patchRec, patchA)
	if patchRec.Code != http.StatusNotFound {
		t.Fatalf("A PATCH B-id status = %d, want 404", patchRec.Code)
	}

	delA := httptest.NewRequest(http.MethodDelete, "https://example.test/docs/secret", nil)
	delA.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieA})
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, delA)
	if delRec.Code != http.StatusNotFound {
		t.Fatalf("A DELETE B-id status = %d, want 404", delRec.Code)
	}
}

func testExampleAuth(t *testing.T) (*auth.Authenticator, *auth.MemoryStore) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		raw[i] ^= byte(i + 1)
	}
	svc, err := auth.NewTokenService(auth.Config{
		Issuer:    "https://liteframe.example",
		Keys:      map[string]string{"k1": base64.StdEncoding.EncodeToString(raw)},
		ActiveKID: "k1",
	})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewMemoryStore(nil, 0, 0, nil)
	return &auth.Authenticator{Tokens: svc, Store: sessions}, sessions
}

func issueExampleSession(t *testing.T, a *auth.Authenticator, store *auth.MemoryStore, accountID, userID string) string {
	t.Helper()
	plain, rec, err := store.Create(context.Background(), auth.CreateSession{
		AccountID: accountID,
		UserID:    userID,
	})
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Tokens.Sign(auth.TokenTypeSession, auth.Claims{
		AccountID:  rec.AccountID,
		UserID:     rec.UserID,
		SessionID:  plain,
		RotationID: rec.Rotation.CurrentID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return token
}
