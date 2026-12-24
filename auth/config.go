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
	// Issuer is the JWT iss value. Required; whitespace-only is rejected.
	Issuer string
	// Keys maps key IDs to standard-base64 secret material. At least one entry
	// is required. There is no built-in development key.
	Keys map[string]string
	// ActiveKID is the key used to sign new tokens. It must exist in Keys.
	ActiveKID string
	// AbsoluteLifetime is the token exp-iat duration. Zero means 12 hours.
	// Must be positive and at most 24 hours after defaulting.
	AbsoluteLifetime time.Duration
	// IdleTimeout is stored for session checks in later issues. Zero means 1
	// hour. Must be positive and not longer than AbsoluteLifetime.
	IdleTimeout time.Duration
	// Clock is used for iat/exp and validation. Nil means RealClock.
	Clock Clock
	// TrustedOrigins are extra origins for Protect via Config.OriginConfig.
	// Empty by default. Protect does not read Config directly.
	TrustedOrigins []string
	// EnableHSTS is copied by Config.OriginConfig for Protect. Default false;
	// enable in production because CrossOriginProtection depends on HTTPS.
	EnableHSTS bool
	// DBSC enables Device Bound Session Credentials at login. Default false.
	// When true, successful password and OAuth login send
	// Secure-Session-Registration. Enforcement depends on a stored device
	// key, not this flag.
	DBSC bool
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
	dbsc      bool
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

	cfg.Issuer = strings.TrimSpace(cfg.Issuer)
	if cfg.Issuer == "" {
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
		dbsc:      cfg.DBSC,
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
