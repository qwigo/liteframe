package auth

import (
	"context"
	"net/http"
	"time"
)

const defaultSessionRecheckInterval = time.Minute

type afterer interface {
	After(d time.Duration) <-chan time.Time
}

// WaitSessionOrStop runs check immediately and then every interval until
// check returns an error or ctx is cancelled. Hosts use this on SSE and
// WebSocket connections to close them after revoke. A non-positive
// interval defaults to one minute. clock is used for the interval
// (FakeClock in tests); a nil clock uses RealClock. This is not an SSE
// server.
func WaitSessionOrStop(ctx context.Context, clock Clock, interval time.Duration, check func() error) error {
	if interval <= 0 {
		interval = defaultSessionRecheckInterval
	}
	if clock == nil {
		clock = RealClock{}
	}
	for {
		if err := check(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-after(clock, interval):
		}
	}
}

func after(clock Clock, d time.Duration) <-chan time.Time {
	if a, ok := clock.(afterer); ok {
		return a.After(d)
	}
	return time.After(d)
}

// CheckOriginExact reports whether r's Origin header equals allowed.
// Hosts should call this during the WebSocket handshake. GET is already
// covered by Protect (CrossOriginProtection); Origin still needs an
// exact match for the upgrade.
func CheckOriginExact(r *http.Request, allowed string) bool {
	if allowed == "" {
		return false
	}
	return r.Header.Get("Origin") == allowed
}
