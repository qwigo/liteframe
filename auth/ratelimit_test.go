package auth

import (
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMemoryLimiterAccountWindow(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	l := NewMemoryLimiter(clock, 0)
	const key = "acct:user@example.test"
	for i := 0; i < AccountFailureLimit; i++ {
		if _, ok := l.Allow(key, AccountFailureLimit); !ok {
			t.Fatalf("Allow before limit on attempt %d", i+1)
		}
		l.Record(key, AccountFailureLimit)
	}
	retry, ok := l.Allow(key, AccountFailureLimit)
	if ok {
		t.Fatal("11th Allow ok, want locked")
	}
	if retry <= 0 {
		t.Fatalf("retryAfter = %v, want > 0", retry)
	}
	clock.Advance(retry)
	if _, ok := l.Allow(key, AccountFailureLimit); !ok {
		t.Fatal("Allow after wait, want ok")
	}
}

func TestMemoryLimiterConcurrentAllowRespectsLimit(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	l := NewMemoryLimiter(clock, 0)
	const key = "acct:burst@example.test"
	const n = 40
	okFlags := make([]bool, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			_, ok := l.Allow(key, AccountFailureLimit)
			okFlags[i] = ok
		}(i)
	}
	wg.Wait()
	var allowed int
	for _, ok := range okFlags {
		if ok {
			allowed++
		}
	}
	if allowed != AccountFailureLimit {
		t.Fatalf("concurrent Allow ok = %d, want %d", allowed, AccountFailureLimit)
	}
	for i := 0; i < allowed; i++ {
		l.Record(key, AccountFailureLimit)
	}
	if _, ok := l.Allow(key, AccountFailureLimit); ok {
		t.Fatal("Allow after concurrent reservations recorded, want locked")
	}
}

func TestMemoryLimiterReleaseDoesNotCountFailure(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	l := NewMemoryLimiter(clock, 0)
	const key = "acct:ok@example.test"
	for i := 0; i < AccountFailureLimit; i++ {
		if _, ok := l.Allow(key, AccountFailureLimit); !ok {
			t.Fatalf("Allow %d after Release path", i+1)
		}
		l.Release(key)
	}
	if _, ok := l.Allow(key, AccountFailureLimit); !ok {
		t.Fatal("Allow after released successes, want ok")
	}
}

func TestMemoryLimiterIPWindow(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	l := NewMemoryLimiter(clock, 0)
	const key = "ip:192.0.2.1"
	for i := 0; i < IPFailureLimit; i++ {
		if _, ok := l.Allow(key, IPFailureLimit); !ok {
			t.Fatalf("Allow before IP limit on attempt %d", i+1)
		}
		l.Record(key, IPFailureLimit)
	}
	retry, ok := l.Allow(key, IPFailureLimit)
	if ok {
		t.Fatal("101st Allow ok, want locked")
	}
	if retry <= 0 {
		t.Fatalf("retryAfter = %v, want > 0", retry)
	}
}

func TestMemoryLimiterDocumentedAsNotShared(t *testing.T) {
	data, err := os.ReadFile("ratelimit.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"not shared across processes",
		"documented gap",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("MemoryLimiter docs missing %q", want)
		}
	}
}

func TestClientIPIgnoresUntrustedXFF(t *testing.T) {
	ip := clientIP("192.0.2.9:9999", "1.2.3.4", nil)
	if got := ip.String(); got != "192.0.2.9" {
		t.Fatalf("untrusted XFF IP = %s, want 192.0.2.9", got)
	}
	ip = clientIP("192.0.2.9:9999", "1.2.3.4", []string{"192.0.2.9"})
	if got := ip.String(); got != "1.2.3.4" {
		t.Fatalf("trusted XFF IP = %s, want 1.2.3.4", got)
	}
}

func TestIPKeyMasksIPv6To64(t *testing.T) {
	ip := net.ParseIP("2001:db8:1:2:3:4:5:6")
	got := ipKey(ip)
	want := net.ParseIP("2001:db8:1:2::").String()
	if got != want {
		t.Fatalf("ipKey = %q, want %q", got, want)
	}
}

func TestNormalizeEmail(t *testing.T) {
	if got := normalizeEmail("  User@Example.TEST "); got != "user@example.test" {
		t.Fatalf("normalizeEmail = %q", got)
	}
}
