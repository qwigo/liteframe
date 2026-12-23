package auth

import (
	"errors"
	"time"
)

// Config holds signing keys and lifetime settings for TokenService.
// Zero AbsoluteLifetime and IdleTimeout mean the spec defaults (12h and 1h).
// There is no default signing key; Keys and Issuer must be supplied.
type Config struct {
	Issuer           string
	Keys             map[string]string
	ActiveKID        string
	AbsoluteLifetime time.Duration
	IdleTimeout      time.Duration
	Clock            Clock
}

// TokenService signs and validates session JWTs. Construct it once at startup
// with NewTokenService; it is safe for concurrent use.
type TokenService struct{}

// NewTokenService validates cfg and returns a TokenService.
func NewTokenService(cfg Config) (*TokenService, error) {
	return nil, errors.New("auth: not implemented")
}
