package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func rotationFixture(t *testing.T) (*FakeClock, *MemoryStore, string, *Session, time.Time) {
	t.Helper()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock := &FakeClock{}
	clock.Set(t0)
	store := NewMemoryStore(clock, 0, 0, nil)
	plain, rec, err := store.Create(context.Background(), CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	return clock, store, plain, rec, t0
}

func TestCompareRotationAcceptsCurrentRIDYoung(t *testing.T) {
	clock, store, plain, rec, t0 := rotationFixture(t)
	clock.Advance(time.Minute)

	out, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatalf("CompareRotation() error = %v", err)
	}
	if out.Status != RotationAccepted {
		t.Fatalf("Status = %v, want RotationAccepted", out.Status)
	}
	if out.IssuePendingToken {
		t.Fatal("IssuePendingToken = true, want false for a 1-minute-old current rid")
	}
	if out.PendingRID != "" {
		t.Fatalf("PendingRID = %q, want empty", out.PendingRID)
	}

	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.PendingID != "" {
		t.Fatalf("PendingID = %q, want empty", got.Rotation.PendingID)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}
}

func TestCompareRotationIssuesPendingOnceAtTenMinutes(t *testing.T) {
	clock, store, plain, rec, t0 := rotationFixture(t)
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); err != nil {
		t.Fatal(err)
	}
	clock.Advance(10 * time.Minute)

	out1, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatalf("first CompareRotation() error = %v", err)
	}
	if out1.Status != RotationAccepted {
		t.Fatalf("first Status = %v, want RotationAccepted", out1.Status)
	}
	if !out1.IssuePendingToken || out1.PendingRID == "" {
		t.Fatalf("first outcome = %+v, want IssuePendingToken with a pending rid", out1)
	}
	if out1.PendingRID == rec.Rotation.CurrentID {
		t.Fatal("pending rid must not equal the current rid")
	}

	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.PendingID != out1.PendingRID {
		t.Fatalf("stored PendingID = %q, want %q", got.Rotation.PendingID, out1.PendingRID)
	}
	if got.Rotation.CurrentID != rec.Rotation.CurrentID {
		t.Fatalf("CurrentID changed to %q, want %q", got.Rotation.CurrentID, rec.Rotation.CurrentID)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}

	out2, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatalf("second CompareRotation() error = %v", err)
	}
	if out2.Status != RotationAccepted {
		t.Fatalf("second Status = %v, want RotationAccepted", out2.Status)
	}
	if !out2.IssuePendingToken {
		t.Fatal("second call must re-send the same pending token")
	}
	if out2.PendingRID != out1.PendingRID {
		t.Fatalf("second PendingRID = %q, want the same %q", out2.PendingRID, out1.PendingRID)
	}

	got, err = store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.PendingID != out1.PendingRID {
		t.Fatalf("pending was replaced: %q vs %q", got.Rotation.PendingID, out1.PendingRID)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}
}

func TestCompareRotationPromotesPendingOnce(t *testing.T) {
	clock, store, plain, rec, t0 := rotationFixture(t)
	clock.Advance(RotationInterval)
	out, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatal(err)
	}
	pending := out.PendingRID
	oldCurrent := rec.Rotation.CurrentID

	promoted, err := store.CompareRotation(context.Background(), plain, pending)
	if err != nil {
		t.Fatalf("promote CompareRotation() error = %v", err)
	}
	if promoted.Status != RotationAccepted {
		t.Fatalf("promote Status = %v, want RotationAccepted", promoted.Status)
	}
	if promoted.IssuePendingToken {
		t.Fatal("promote must not issue another pending token")
	}

	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.CurrentID != pending {
		t.Fatalf("CurrentID = %q, want pending %q", got.Rotation.CurrentID, pending)
	}
	if got.Rotation.PendingID != "" {
		t.Fatalf("PendingID = %q, want empty after promote", got.Rotation.PendingID)
	}
	if got.Rotation.PreviousID != oldCurrent {
		t.Fatalf("PreviousID = %q, want old current %q", got.Rotation.PreviousID, oldCurrent)
	}
	wantUntil := clock.Now().Add(PreviousRIDWindow)
	if !got.Rotation.PreviousUntil.Equal(wantUntil) {
		t.Fatalf("PreviousUntil = %v, want %v", got.Rotation.PreviousUntil, wantUntil)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}

	again, err := store.CompareRotation(context.Background(), plain, pending)
	if err != nil {
		t.Fatal(err)
	}
	if again.Status != RotationAccepted {
		t.Fatalf("second present of promoted rid Status = %v, want RotationAccepted", again.Status)
	}
	got, err = store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.CurrentID != pending || got.Rotation.PendingID != "" {
		t.Fatalf("second promote mutated rotation: %+v", got.Rotation)
	}
	if got.Rotation.PreviousID != oldCurrent {
		t.Fatalf("PreviousID changed after presenting current: %q", got.Rotation.PreviousID)
	}
}

func TestCompareRotationPreviousWindow(t *testing.T) {
	clock, store, plain, rec, _ := rotationFixture(t)
	clock.Advance(RotationInterval)
	out, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatal(err)
	}
	oldCurrent := rec.Rotation.CurrentID
	if _, err := store.CompareRotation(context.Background(), plain, out.PendingRID); err != nil {
		t.Fatal(err)
	}

	clock.Advance(59 * time.Second)
	prev, err := store.CompareRotation(context.Background(), plain, oldCurrent)
	if err != nil {
		t.Fatalf("previous at +59s error = %v", err)
	}
	if prev.Status != RotationAccepted {
		t.Fatalf("previous at +59s Status = %v, want RotationAccepted", prev.Status)
	}
	if prev.IssuePendingToken {
		t.Fatal("previous accept must not issue a pending token")
	}

	clock.Advance(2 * time.Second) // +61s from promote
	expired, err := store.CompareRotation(context.Background(), plain, oldCurrent)
	if err != nil {
		t.Fatalf("previous at +61s error = %v", err)
	}
	if expired.Status != RotationReuse {
		t.Fatalf("previous at +61s Status = %v, want RotationReuse", expired.Status)
	}
}

func TestCompareRotationUnknownRIDRevokes(t *testing.T) {
	_, store, plain, rec, _ := rotationFixture(t)

	out, err := store.CompareRotation(context.Background(), plain, "stolen-old")
	if err != nil {
		t.Fatalf("CompareRotation(stolen-old) error = %v", err)
	}
	if out.Status != RotationReuse {
		t.Fatalf("Status = %v, want RotationReuse", out.Status)
	}
	if out.IssuePendingToken {
		t.Fatal("reuse must not issue a pending token")
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Check after reuse error = %v, want ErrNoSession", err)
	}

	// The original current rid must also fail: the session is gone.
	_, err = store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("CompareRotation after revoke error = %v, want ErrNoSession", err)
	}
}

func rotationAuth(t *testing.T, clock *FakeClock) (*Authenticator, *MemoryStore, http.Handler) {
	t.Helper()
	a, store := testAuth(t, clock)
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	return a, store, h
}

func authGet(h http.Handler, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	if token != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func cookieOr(t *testing.T, rec *httptest.ResponseRecorder, fallback string) string {
	t.Helper()
	if v, ok := sessionCookieValue(t, rec); ok {
		return v
	}
	return fallback
}

func rotateOnce(t *testing.T, clock *FakeClock, h http.Handler, token string) string {
	t.Helper()
	clock.Advance(RotationInterval)
	rec := authGet(h, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("issue pending status = %d, want 200", rec.Code)
	}
	pending, ok := sessionCookieValue(t, rec)
	if !ok {
		t.Fatal("expected pending Set-Cookie")
	}
	rec = authGet(h, pending)
	if rec.Code != http.StatusOK {
		t.Fatalf("promote status = %d, want 200", rec.Code)
	}
	return cookieOr(t, rec, pending)
}

func TestRotationThiefRotatesFirstSignsBothOut(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store, h := rotationAuth(t, clock)
	plain, userCookie := issueSession(t, a, store, "acct_1", "user_1")
	thiefCookie := userCookie

	thiefCookie = rotateOnce(t, clock, h, thiefCookie)
	clock.Advance(PreviousRIDWindow + time.Second)

	userRec := authGet(h, userCookie)
	if userRec.Code != http.StatusFound {
		t.Fatalf("user after thief rotation status = %d, want 302", userRec.Code)
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session after reuse error = %v, want ErrNoSession", err)
	}
	thiefRec := authGet(h, thiefCookie)
	if thiefRec.Code != http.StatusFound {
		t.Fatalf("thief after reuse status = %d, want 302 (both signed out)", thiefRec.Code)
	}
}

func TestRotationUserRotatesFirstSignsBothOut(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store, h := rotationAuth(t, clock)
	plain, userCookie := issueSession(t, a, store, "acct_1", "user_1")
	thiefCookie := userCookie

	userCookie = rotateOnce(t, clock, h, userCookie)
	clock.Advance(PreviousRIDWindow + time.Second)

	thiefRec := authGet(h, thiefCookie)
	if thiefRec.Code != http.StatusFound {
		t.Fatalf("thief after user rotation status = %d, want 302", thiefRec.Code)
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session after reuse error = %v, want ErrNoSession", err)
	}
	userRec := authGet(h, userCookie)
	if userRec.Code != http.StatusFound {
		t.Fatalf("user after reuse status = %d, want 302 (both signed out)", userRec.Code)
	}
}

func TestRotationBothReceiveSamePendingSecondRotationEndsBoth(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store, h := rotationAuth(t, clock)
	plain, shared := issueSession(t, a, store, "acct_1", "user_1")

	clock.Advance(RotationInterval)
	userRec := authGet(h, shared)
	thiefRec := authGet(h, shared)
	if userRec.Code != http.StatusOK || thiefRec.Code != http.StatusOK {
		t.Fatalf("pending issue statuses = %d/%d, want 200/200", userRec.Code, thiefRec.Code)
	}
	userPending, ok := sessionCookieValue(t, userRec)
	if !ok {
		t.Fatal("user missing pending cookie")
	}
	thiefPending, ok := sessionCookieValue(t, thiefRec)
	if !ok {
		t.Fatal("thief missing pending cookie")
	}
	if userPending != thiefPending {
		t.Fatalf("pending rids differ: %q vs %q", userPending, thiefPending)
	}

	// First rotation: both hold the same pending; presenting it promotes once.
	if rec := authGet(h, userPending); rec.Code != http.StatusOK {
		t.Fatalf("user promote status = %d, want 200", rec.Code)
	}

	// Second rotation: user promotes again; thief still holds the first pending.
	userLatest := rotateOnce(t, clock, h, userPending)
	clock.Advance(PreviousRIDWindow + time.Second)

	if rec := authGet(h, thiefPending); rec.Code != http.StatusFound {
		t.Fatalf("thief after second rotation status = %d, want 302", rec.Code)
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session after second-rotation reuse error = %v, want ErrNoSession", err)
	}
	if rec := authGet(h, userLatest); rec.Code != http.StatusFound {
		t.Fatalf("user after reuse status = %d, want 302 (both end)", rec.Code)
	}
}

func TestRotationSlowResponseKeepsUserSignedIn(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store, h := rotationAuth(t, clock)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")

	clock.Advance(RotationInterval)
	slow := authGet(h, token)
	later := authGet(h, token)
	if slow.Code != http.StatusOK || later.Code != http.StatusOK {
		t.Fatalf("statuses = %d/%d, want 200/200", slow.Code, later.Code)
	}
	laterCookie, ok := sessionCookieValue(t, later)
	if !ok {
		t.Fatal("later response missing pending cookie")
	}
	slowCookie, ok := sessionCookieValue(t, slow)
	if !ok {
		t.Fatal("slow response missing pending cookie")
	}
	if slowCookie != laterCookie {
		t.Fatalf("slow pending %q != later pending %q", slowCookie, laterCookie)
	}

	// Later response is applied first, then the delayed slow response.
	applied := laterCookie
	applied = cookieOr(t, slow, applied)
	if rec := authGet(h, applied); rec.Code != http.StatusOK {
		t.Fatalf("after delayed cookie status = %d, want 200", rec.Code)
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); err != nil {
		t.Fatalf("session should still be live: %v", err)
	}
}

func TestRotationFiveLostPendingResponsesStillSignedIn(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store, h := rotationAuth(t, clock)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")

	clock.Advance(RotationInterval)
	for i := 0; i < 5; i++ {
		rec := authGet(h, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("lost response %d status = %d, want 200", i+1, rec.Code)
		}
		if _, ok := sessionCookieValue(t, rec); !ok {
			t.Fatalf("lost response %d missing pending Set-Cookie", i+1)
		}
	}
	rec := authGet(h, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("client still on current rid status = %d, want 200", rec.Code)
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); err != nil {
		t.Fatalf("session should still be live: %v", err)
	}
}

func TestRotationParallelPreviousTokensSucceed(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store, h := rotationAuth(t, clock)
	_, oldToken := issueSession(t, a, store, "acct_1", "user_1")

	clock.Advance(RotationInterval)
	pendingRec := authGet(h, oldToken)
	pending, ok := sessionCookieValue(t, pendingRec)
	if !ok {
		t.Fatal("missing pending cookie")
	}
	if rec := authGet(h, pending); rec.Code != http.StatusOK {
		t.Fatalf("promote status = %d, want 200", rec.Code)
	}

	const n = 8
	var wg sync.WaitGroup
	errCh := make(chan string, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			rec := authGet(h, oldToken)
			if rec.Code != http.StatusOK {
				errCh <- "status"
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatalf("previous token request failed: %s", msg)
	}
}

func TestRotationHoursOfNormalUseNoReuse(t *testing.T) {
	clock := &FakeClock{}
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock.Set(t0)
	a, store, h := rotationAuth(t, clock)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	created, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	fullSignIn := created.LastFullSignIn

	// 70 × 9 minutes = 10.5 hours, under the 12-hour absolute lifetime.
	for i := 0; i < 70; i++ {
		clock.Advance(9 * time.Minute)
		rec := authGet(h, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("step %d status = %d, want 200", i+1, rec.Code)
		}
		token = cookieOr(t, rec, token)
	}
	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatalf("session died during normal use: %v", err)
	}
	if !got.LastFullSignIn.Equal(fullSignIn) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, fullSignIn)
	}
}

func TestCompareRotationParallelPromoteSingleWinner(t *testing.T) {
	clock, store, plain, rec, _ := rotationFixture(t)
	clock.Advance(RotationInterval)
	out, err := store.CompareRotation(context.Background(), plain, rec.Rotation.CurrentID)
	if err != nil {
		t.Fatal(err)
	}
	pending := out.PendingRID
	oldCurrent := rec.Rotation.CurrentID

	const n = 20
	var wg sync.WaitGroup
	errCh := make(chan error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			got, err := store.CompareRotation(context.Background(), plain, pending)
			if err != nil {
				errCh <- err
				return
			}
			if got.Status != RotationAccepted {
				errCh <- errors.New("not accepted")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotation.CurrentID != pending {
		t.Fatalf("CurrentID = %q, want the pending rid %q (single winner)", got.Rotation.CurrentID, pending)
	}
	if got.Rotation.PendingID != "" {
		t.Fatalf("PendingID = %q, want empty", got.Rotation.PendingID)
	}
	if got.Rotation.PreviousID != oldCurrent {
		t.Fatalf("PreviousID = %q, want old current %q", got.Rotation.PreviousID, oldCurrent)
	}
}
