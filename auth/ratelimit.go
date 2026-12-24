package auth

import (
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// AccountFailureLimit is the number of failed logins per normalized
	// email in FailureWindow before the account key is locked out.
	AccountFailureLimit = 10
	// IPFailureLimit is the number of failed logins per client IP (IPv6
	// addresses are masked to /64) in FailureWindow.
	IPFailureLimit = 100
	// FailureWindow is the sliding window for failed-attempt counts and
	// the maximum lockout duration.
	FailureWindow = 15 * time.Minute
	// DefaultMaxPasswordHash is the default in-process semaphore for
	// concurrent PasswordVerifier.Verify calls.
	DefaultMaxPasswordHash = 4
)

// FailedAttemptLimiter gates login attempts after repeated failures.
// Keys are opaque strings (normalized email or IP). Implementations must
// not sleep; callers send 429 Retry-After when ok is false.
//
// Allow must atomically reserve a slot under limit so concurrent callers
// cannot all proceed. Record converts that reservation into a counted
// failure. Release drops the reservation when the attempt succeeded or
// was not a credential failure.
type FailedAttemptLimiter interface {
	Allow(key string, limit int) (retryAfter time.Duration, ok bool)
	Record(key string, limit int)
	Release(key string)
}

// MemoryLimiter is an in-process FailedAttemptLimiter. Counters are not shared across processes.
// Production hosts that run more than one process must use a shared limiter
// (for example Redis); a Redis limiter is a documented gap and is not part
// of this package.
type MemoryLimiter struct {
	clock  Clock
	window time.Duration
	mu     sync.Mutex
	// failures holds timestamps of recorded failures per key.
	failures map[string][]time.Time
	// pending is the number of Allow reservations not yet Record/Release.
	pending map[string]int
	// lockUntil is an extra lockout that doubles up to window.
	lockUntil map[string]time.Time
	lockFor   map[string]time.Duration
}

// NewMemoryLimiter returns a MemoryLimiter. A nil clock uses RealClock.
// A non-positive window uses FailureWindow (15 minutes).
func NewMemoryLimiter(clock Clock, window time.Duration) *MemoryLimiter {
	if clock == nil {
		clock = RealClock{}
	}
	if window <= 0 {
		window = FailureWindow
	}
	return &MemoryLimiter{
		clock:     clock,
		window:    window,
		failures:  make(map[string][]time.Time),
		pending:   make(map[string]int),
		lockUntil: make(map[string]time.Time),
		lockFor:   make(map[string]time.Duration),
	}
}

// Allow reports whether a login attempt for key may proceed. limit is
// the maximum failures in the window (AccountFailureLimit or
// IPFailureLimit). When ok is false, retryAfter is positive and at most
// the window (15 minutes).
func (l *MemoryLimiter) Allow(key string, limit int) (time.Duration, bool) {
	if l == nil {
		return 0, true
	}
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(key, now)

	if until, ok := l.lockUntil[key]; ok && now.Before(until) {
		return clampRetry(until.Sub(now), l.window), false
	}
	fails := l.failures[key]
	if len(fails)+l.pending[key] >= limit {
		retry := l.window
		if len(fails) > 0 {
			retry = fails[0].Add(l.window).Sub(now)
			if retry <= 0 {
				retry = time.Second
			}
		}
		return clampRetry(retry, l.window), false
	}
	l.pending[key]++
	return 0, true
}

// Record stores a failed attempt for key. When called after Allow, it
// consumes the reservation instead of counting a second failure. When
// the in-window count reaches limit, lockout starts at the remaining
// window and doubles on later failures, capped at the 15-minute window.
func (l *MemoryLimiter) Record(key string, limit int) {
	if l == nil {
		return
	}
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.takePending(key)
	l.failures[key] = append(l.failures[key], now)
	l.pruneLocked(key, now)
	if len(l.failures[key]) < limit {
		return
	}
	next := l.lockFor[key] * 2
	if next <= 0 {
		next = l.window
	}
	if next > l.window {
		next = l.window
	}
	l.lockFor[key] = next
	until := now.Add(next)
	if existing, ok := l.lockUntil[key]; ok && existing.After(until) {
		until = existing
	}
	l.lockUntil[key] = until
}

// Release drops a reservation taken by Allow. Call it when the attempt
// succeeded or was not a credential failure (so the slot is not counted).
func (l *MemoryLimiter) Release(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.takePending(key)
}

func (l *MemoryLimiter) takePending(key string) {
	n := l.pending[key]
	if n <= 0 {
		return
	}
	if n == 1 {
		delete(l.pending, key)
		return
	}
	l.pending[key] = n - 1
}

func (l *MemoryLimiter) pruneLocked(key string, now time.Time) {
	cutoff := now.Add(-l.window)
	fails := l.failures[key]
	i := 0
	for i < len(fails) && !fails[i].After(cutoff) {
		i++
	}
	if i > 0 {
		fails = append([]time.Time(nil), fails[i:]...)
	}
	if len(fails) == 0 {
		delete(l.failures, key)
	} else {
		l.failures[key] = fails
	}
	if until, ok := l.lockUntil[key]; ok && !now.Before(until) {
		delete(l.lockUntil, key)
	}
}

func clampRetry(d, max time.Duration) time.Duration {
	if d > max {
		return max
	}
	if d < time.Second {
		return time.Second
	}
	return d
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func ipKey(ip net.IP) string {
	if ip == nil {
		return "unknown"
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	masked := ip.Mask(net.CIDRMask(64, 128))
	return masked.String()
}

func parseRemoteIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(host)
}

func clientIP(remoteAddr string, xff string, trusted []string) net.IP {
	ip := parseRemoteIP(remoteAddr)
	if ip == nil {
		return nil
	}
	if xff == "" || !isTrustedProxy(ip, trusted) {
		return ip
	}
	first := strings.TrimSpace(strings.Split(xff, ",")[0])
	if forwarded := net.ParseIP(first); forwarded != nil {
		return forwarded
	}
	return ip
}

func isTrustedProxy(ip net.IP, proxies []string) bool {
	for _, p := range proxies {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(p); err == nil {
			if cidr.Contains(ip) {
				return true
			}
			continue
		}
		if parsed := net.ParseIP(p); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}
