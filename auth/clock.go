package auth

import "time"

// Clock supplies the current time. TokenService uses it for iat/exp and
// jwt.WithTimeFunc so tests can inject a fake clock instead of sleeping.
type Clock interface {
	Now() time.Time
}

// RealClock is a Clock backed by time.Now.
type RealClock struct{}

// Now returns the current local time.
func (RealClock) Now() time.Time {
	return time.Now()
}

// FakeClock is a Clock that tests control with Set and Advance.
type FakeClock struct {
	now time.Time
}

// Now returns the fake current time.
func (c *FakeClock) Now() time.Time {
	return c.now
}

// Set replaces the fake current time.
func (c *FakeClock) Set(t time.Time) {
	c.now = t
}

// Advance moves the fake current time forward by d.
func (c *FakeClock) Advance(d time.Duration) {
	c.now = c.now.Add(d)
}
