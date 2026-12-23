package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"
)

func TestWaitSessionOrStopAfterRevoke(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)
	plain, rec, err := store.Create(context.Background(), CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- WaitSessionOrStop(ctx, clock, time.Minute, func() error {
			_, err := store.Check(ctx, plain, rec.AccountID, rec.UserID)
			return err
		})
	}()
	waitForFakeWaiter(t, clock)
	if err := store.Revoke(ctx, plain); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrNoSession) {
			t.Fatalf("WaitSessionOrStop error = %v, want ErrNoSession", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitSessionOrStop did not return after revoke+advance")
	}
}

func TestWaitSessionOrStopCancelWithoutRevoke(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	store := NewMemoryStore(clock, 0, 0, nil)
	plain, rec, err := store.Create(context.Background(), CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- WaitSessionOrStop(ctx, clock, time.Minute, func() error {
			_, err := store.Check(ctx, plain, rec.AccountID, rec.UserID)
			return err
		})
	}()
	waitForFakeWaiter(t, clock)
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("WaitSessionOrStop error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitSessionOrStop did not return after cancel")
	}
}

func waitForFakeWaiter(t *testing.T, clock *FakeClock) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for clock.waiterCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("FakeClock waiter was never registered")
		}
		runtime.Gosched()
	}
}

func TestCheckOriginExact(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.test/ws", nil)
	req.Header.Set("Origin", "https://example.test")
	if !CheckOriginExact(req, "https://example.test") {
		t.Fatal("exact origin should match")
	}
	if CheckOriginExact(req, "https://evil.test") {
		t.Fatal("other origin should not match")
	}
	if CheckOriginExact(req, "") {
		t.Fatal("empty allowed should fail closed")
	}
}
