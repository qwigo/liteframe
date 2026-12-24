//go:build review

package review

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/qwigo/liteframe/auth"
)

func TestAttempt_AccountRateLimitSequential(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	a.Verifier = &countingVerifier{}
	var saw429 bool
	for i := 0; i < auth.AccountFailureLimit+1; i++ {
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, loginForm("victim@example.test", "wrong", "/"))
		if rec.Code == http.StatusTooManyRequests {
			saw429 = true
			if rec.Header().Get("Retry-After") == "" {
				t.Fatal("429 missing Retry-After")
			}
			break
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d", i+1, rec.Code)
		}
	}
	if !saw429 {
		t.Fatal("sequential account failures never returned 429")
	}
}

func TestAttempt_XFFIgnoredWithoutTrustedProxy(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	a.Verifier = &countingVerifier{}
	a.TrustedProxies = nil
	for i := 0; i < 5; i++ {
		req := loginForm("xff@example.test", "wrong", "/")
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.RemoteAddr = "192.0.2.1:9"
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d", rec.Code)
		}
	}
}

func TestFinding_ConcurrentFailuresBypassAccountLimit(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	a.Verifier = &countingVerifier{}
	a.MaxPasswordHash = 64

	const n = 40
	codes := make([]int, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			a.LoginHandler().ServeHTTP(rec, loginForm("burst@example.test", "wrong", "/"))
			codes[i] = rec.Code
		}(i)
	}
	wg.Wait()

	var n401, n429 int
	for _, c := range codes {
		switch c {
		case http.StatusUnauthorized:
			n401++
		case http.StatusTooManyRequests:
			n429++
		}
	}
	if n401 <= auth.AccountFailureLimit {
		return
	}
	t.Fatalf("FINDING: %d concurrent wrong-password POSTs received 401 (spec cap %d); 429 count=%d", n401, auth.AccountFailureLimit, n429)
}

func TestPoC_NilLimiterAllowsUnlimitedFailures(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	a.Limiter = nil
	a.Verifier = &countingVerifier{}
	const n = auth.AccountFailureLimit + 5
	for i := 0; i < n; i++ {
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, loginForm("nolimit@example.test", "wrong", "/"))
		if rec.Code == http.StatusTooManyRequests {
			t.Fatal("nil Limiter returned 429")
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d", rec.Code)
		}
	}
	t.Logf("Limiter==nil allowed %d sequential failures with no 429 (documented host duty)", n)
}

func TestPoC_MemoryLimiterKeepsDistinctKeys(t *testing.T) {
	clock := newClock(t)
	lim := auth.NewMemoryLimiter(clock, 0)
	const keys = 200
	for i := 0; i < keys; i++ {
		k := "acct:unbounded-" + itoa(i) + "@example.test"
		for j := 0; j < auth.AccountFailureLimit; j++ {
			lim.Record(k, auth.AccountFailureLimit)
		}
	}
	_, ok := lim.Allow("acct:unbounded-0@example.test", auth.AccountFailureLimit)
	if ok {
		t.Fatal("expected first key to still be locked after recording 200 other keys")
	}
	// Reaching here shows keys are retained with no public cap.
}

func TestFinding_EmailAliasBypassesAccountBucket(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	v := &countingVerifier{}
	a.Verifier = v
	for i := 0; i < auth.AccountFailureLimit+1; i++ {
		email := "user+" + itoa(i) + "@example.test"
		rec := httptest.NewRecorder()
		a.LoginHandler().ServeHTTP(rec, loginForm(email, "wrong", "/"))
		if rec.Code == http.StatusTooManyRequests {
			t.Fatal("plus-alias emails shared an account bucket; this finding is gone")
		}
	}
	if v.calls.Load() <= int32(auth.AccountFailureLimit) {
		t.Fatalf("verifier calls = %d, want more than the account cap via aliases", v.calls.Load())
	}
	t.Fatalf("FINDING: %d distinct user+N@ emails each failed without 429; normalizeEmail only lowercases", v.calls.Load())
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [12]byte
	n := len(b)
	neg := i < 0
	if neg {
		i = -i
	}
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		n--
		b[n] = '-'
	}
	return string(b[n:])
}
