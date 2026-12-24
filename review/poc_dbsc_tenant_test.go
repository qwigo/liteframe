//go:build review

package review

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/qwigo/liteframe/auth"
)

func TestAttempt_DeviceBindingEnforcedAfterGrace(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	plain, token, _ := issueSession(t, a, "acct_1", "user_1")
	pub := make([]byte, 65)
	pub[0] = 0x04
	for i := 1; i < 65; i++ {
		pub[i] = byte(i)
	}
	if _, err := a.Store.BindDevice(context.Background(), plain, pub); err != nil {
		t.Fatalf("BindDevice: %v", err)
	}

	h := protectedOK(a)
	clock.Advance(29 * time.Second)
	if rec := getWithSession(t, h, token); rec.Code != http.StatusOK {
		t.Fatalf("within grace status = %d, want 200", rec.Code)
	}

	clock.Advance(2 * time.Second)
	rec := getWithSession(t, h, token)
	if rec.Code == http.StatusOK {
		t.Fatal("session cookie alone accepted after 30s grace")
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName && c.MaxAge < 0 {
			t.Fatal("missing bound cookie cleared the session cookie")
		}
	}
	if _, err := a.Store.Check(context.Background(), plain, "acct_1", "user_1"); err != nil {
		t.Fatalf("session was revoked when bound cookie missing: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/secret", nil)
	req.Host = testHost
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	req.Header.Set("Secure-Session-Skipped", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("Secure-Session-Skipped granted access")
	}

	req = httptest.NewRequest(http.MethodGet, "https://"+testHost+"/secret", nil)
	req.Host = testHost
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	req.AddCookie(&http.Cookie{Name: auth.BoundCookieName, Value: token}) // session typ as bound
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("session JWT accepted as bound cookie")
	}
}

func TestAttempt_DeviceKeyCannotBeReplaced(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	plain, _, _ := issueSession(t, a, "acct_1", "user_1")
	k1 := bytesKey(1)
	k2 := bytesKey(2)
	id1, err := a.Store.BindDevice(context.Background(), plain, k1)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := a.Store.BindDevice(context.Background(), plain, k2)
	if !errors.Is(err, auth.ErrDeviceKeyPresent) {
		t.Fatalf("second BindDevice err = %v, want ErrDeviceKeyPresent", err)
	}
	if id2 != id1 && id2 != "" && id1 != "" {
		// identifier of the existing key may be returned
	}
	ch, err := a.Store.AddChallenge(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Store.ConsumeChallenge(context.Background(), plain, ch); err != nil {
		t.Fatal(err)
	}
	if err := a.Store.ConsumeChallenge(context.Background(), plain, ch); !errors.Is(err, auth.ErrChallengeInvalid) {
		t.Fatalf("replay ConsumeChallenge err = %v, want ErrChallengeInvalid", err)
	}
}

func TestAttempt_AccountScopeUnexported(t *testing.T) {
	var s auth.AccountScope
	rt := reflect.TypeOf(s)
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if f.PkgPath == "" {
			t.Fatalf("AccountScope field %s is exported; host code could mint another tenant", f.Name)
		}
	}
	if _, ok := auth.ScopeFromClaims(nil); ok {
		t.Fatal("ScopeFromClaims(nil) ok")
	}
	sc, ok := auth.ScopeFromClaims(&auth.Claims{AccountID: "acct_1", UserID: "user_1"})
	if !ok || sc.AccountID() != "acct_1" {
		t.Fatalf("ScopeFromClaims = %+v ok=%v", sc, ok)
	}
}

func TestAttempt_TenantLookupUsesScope(t *testing.T) {
	// Host-style map keyed by (account, id), matching example/resource.go.
	type key struct{ account, id string }
	docs := map[key]string{{account: "acct_a", id: "doc1"}: "secret-a"}
	get := func(scope auth.AccountScope, id string) (string, error) {
		k := key{account: scope.AccountID(), id: id}
		v, ok := docs[k]
		if !ok {
			return "", errors.New("not found")
		}
		return v, nil
	}
	a, ok := auth.ScopeFromClaims(&auth.Claims{AccountID: "acct_a"})
	if !ok {
		t.Fatal("scope A")
	}
	b, ok := auth.ScopeFromClaims(&auth.Claims{AccountID: "acct_b"})
	if !ok {
		t.Fatal("scope B")
	}
	if _, err := get(b, "doc1"); err == nil {
		t.Fatal("tenant B read tenant A's doc")
	}
	got, err := get(a, "doc1")
	if err != nil || got != "secret-a" {
		t.Fatalf("tenant A get: %q %v", got, err)
	}
}

func TestAttempt_DBSCRegisterIsPOSTOnly(t *testing.T) {
	a, _ := newAuth(t, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+auth.DBSCRegisterPath, nil)
	rec := httptest.NewRecorder()
	a.DBSCRegisterHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET register status = %d, want 405", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "https://"+testHost+auth.DBSCRefreshPath, nil)
	rec = httptest.NewRecorder()
	a.DBSCRefreshHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET refresh status = %d, want 405", rec.Code)
	}
}

func bytesKey(seed byte) []byte {
	b := make([]byte, 65)
	b[0] = 0x04
	for i := 1; i < 65; i++ {
		b[i] = seed + byte(i)
	}
	return b
}
