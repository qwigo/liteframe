package auth

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	defaultAbsoluteLifetime = 12 * time.Hour
	maxAbsoluteLifetime     = 24 * time.Hour
	defaultIdleTimeout      = time.Hour
	minKeyBytes             = 32
	minDistinctKeyBytes     = 16
)

// Config holds signing keys and lifetime settings for TokenService.
// Zero AbsoluteLifetime and IdleTimeout mean the spec defaults (12h and 1h).
// There is no default signing key; Keys and Issuer must be supplied.
//
// Each Keys value is standard base64 (the output of `openssl rand -base64 32`)
// that decodes to at least 32 bytes with at least 16 distinct byte values.
// Key rotation is done by constructing a new TokenService with an updated map:
// add a new key, make it active, keep the old key until the absolute lifetime
// has passed, then omit it. After a leak, omit the old key immediately.
type Config struct {
	Issuer           string
	Keys             map[string]string
	ActiveKID        string
	AbsoluteLifetime time.Duration
	IdleTimeout      time.Duration
	Clock            Clock
}

// TokenService signs and validates session JWTs. Construct it once at startup
// with NewTokenService; it is safe for concurrent use. Maps are copied at
// construction and not mutated afterward.
type TokenService struct {
	issuer    string
	keys      map[string][]byte
	activeKID string
	absolute  time.Duration
	idle      time.Duration
	clock     Clock
}

var (
	errIssuerRequired   = errors.New("auth: issuer is required")
	errKeysRequired     = errors.New("auth: at least one signing key is required")
	errActiveKID        = errors.New("auth: active key id is not in the key map")
	errInvalidKey       = errors.New("auth: signing key is invalid")
	errAbsoluteLifetime = errors.New("auth: absolute lifetime must be positive and at most 24h")
	errIdleTimeout      = errors.New("auth: idle timeout must be positive and not longer than the absolute lifetime")
)

// NewTokenService validates cfg and returns a TokenService. Missing or invalid
// settings return an error; the process must not start with a half-configured
// service. Keys are copied so later mutation of cfg.Keys cannot affect signing.
func NewTokenService(cfg Config) (*TokenService, error) {
	if cfg.AbsoluteLifetime == 0 {
		cfg.AbsoluteLifetime = defaultAbsoluteLifetime
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = RealClock{}
	}

	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, errIssuerRequired
	}
	if len(cfg.Keys) == 0 {
		return nil, errKeysRequired
	}
	if cfg.ActiveKID == "" {
		return nil, errActiveKID
	}
	if _, ok := cfg.Keys[cfg.ActiveKID]; !ok {
		return nil, errActiveKID
	}
	if cfg.AbsoluteLifetime <= 0 || cfg.AbsoluteLifetime > maxAbsoluteLifetime {
		return nil, errAbsoluteLifetime
	}
	if cfg.IdleTimeout <= 0 || cfg.IdleTimeout > cfg.AbsoluteLifetime {
		return nil, errIdleTimeout
	}

	keys := make(map[string][]byte, len(cfg.Keys))
	for kid, encoded := range cfg.Keys {
		decoded, err := decodeSigningKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("auth: signing key %q is invalid", kid)
		}
		cp := make([]byte, len(decoded))
		copy(cp, decoded)
		keys[kid] = cp
	}

	return &TokenService{
		issuer:    cfg.Issuer,
		keys:      keys,
		activeKID: cfg.ActiveKID,
		absolute:  cfg.AbsoluteLifetime,
		idle:      cfg.IdleTimeout,
		clock:     cfg.Clock,
	}, nil
}

func decodeSigningKey(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, errInvalidKey
	}
	if len(raw) < minKeyBytes {
		return nil, errInvalidKey
	}
	if distinctBytes(raw) < minDistinctKeyBytes {
		return nil, errInvalidKey
	}
	return raw, nil
}

func distinctBytes(b []byte) int {
	var seen [256]bool
	n := 0
	for _, v := range b {
		if !seen[v] {
			seen[v] = true
			n++
		}
	}
	return n
}
