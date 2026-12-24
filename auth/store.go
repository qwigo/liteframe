package auth

import (
	"context"
	"time"
)

// Store persists login sessions. Create stores a SHA-256 hash of a
// crypto/rand.Text session ID, not the ID itself. Check returns ErrNoSession
// when the record is missing, the account or user does not match, a timeout
// has passed, or the principal is disabled. Any other error is an internal
// failure (fail closed).
//
// Device-binding methods persist challenges and the registered public key
// on Session.Device. A stored key is never replaced.
type Store interface {
	Create(ctx context.Context, in CreateSession) (plainSessionID string, rec *Session, err error)
	Check(ctx context.Context, plainSessionID, accountID, userID string) (*Session, error)
	// CompareRotation is one atomic step: accept current/pending/previous,
	// issue a pending rid when the current rid is at least RotationInterval
	// old, or revoke the session on reuse of any other rid.
	CompareRotation(ctx context.Context, plainSessionID, rid string) (RotationOutcome, error)
	Revoke(ctx context.Context, plainSessionID string) error
	RevokeAllForUser(ctx context.Context, accountID, userID string) error
	RevokeByPublicID(ctx context.Context, accountID, userID, publicID string) error
	ListForUser(ctx context.Context, accountID, userID string) ([]SessionInfo, error)
	// AddChallenge stores a single-use challenge on the session with a
	// five-minute expiry and retains the few most recent values.
	AddChallenge(ctx context.Context, plainSessionID string) (challenge string, err error)
	// ConsumeChallenge succeeds only once for an unexpired challenge.
	ConsumeChallenge(ctx context.Context, plainSessionID, challenge string) error
	// BindDevice stores the public key and a DBSC session identifier.
	// It fails if a key is already stored; the existing key is unchanged.
	BindDevice(ctx context.Context, plainSessionID string, publicKey []byte) (identifier string, err error)
}

// CreateSession is the input to Store.Create. The store generates the
// plaintext session ID, public listing ID, and initial rotation ID.
type CreateSession struct {
	AccountID string
	UserID    string
	// UserAgent is a coarse browser/OS label (see CoarseUserAgent), not
	// the raw header.
	UserAgent string
}

// SessionInfo is a listing DTO for the active-sessions page. It never includes
// the session ID or ID hash. Current is filled by the caller when they know
// which listing row matches the request's session.
type SessionInfo struct {
	PublicID    string    `json:"public_id"`
	CreatedAt   time.Time `json:"created_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	UserAgent   string    `json:"user_agent,omitempty"`
	DeviceBound bool      `json:"device_bound"`
	Current     bool      `json:"current"`
}

// PrincipalStatus reports whether an account or user is disabled. MemoryStore
// accepts an optional implementation; a Disabled error is returned as-is from
// Check (not converted to ErrNoSession) so middleware can fail closed.
// Implementations must not call Store.Check (MemoryStore invokes Disabled
// from Check).
type PrincipalStatus interface {
	Disabled(ctx context.Context, accountID, userID string) (bool, error)
}

// Session is a persisted login session. The plaintext session ID is never
// stored; IDHash is SHA-256 of that ID so a store leak does not expose it.
// PublicID is a separate random identifier for listing and per-session
// revocation UI, never equal to the session ID.
type Session struct {
	// IDHash is SHA-256 of the plaintext session ID, not the ID itself.
	IDHash [32]byte
	// PublicID is a random listing identifier, not the session ID.
	PublicID       string
	AccountID      string
	UserID         string
	CreatedAt      time.Time
	LastSeenAt     time.Time
	LastFullSignIn time.Time
	Rotation       RotationState
	Device         DeviceBinding
	// UserAgent is a coarse browser/OS label for the active-sessions page.
	// Empty until login records it.
	UserAgent string
}

// RotationState is the theft-detection rotation IDs from spec §10.
// CompareRotation updates these fields in one atomic step.
type RotationState struct {
	CurrentID     string
	CurrentAt     time.Time
	PreviousID    string
	PreviousUntil time.Time
	PendingID     string
}

// DeviceBinding holds Device Bound Session Credentials state from spec §16.
type DeviceBinding struct {
	PublicKey []byte
	BoundAt   time.Time
	// Identifier is the DBSC session_identifier, not the session ID.
	Identifier string
	Challenges []DeviceChallenge
}

// DeviceChallenge is a single-use DBSC challenge stored on the session.
type DeviceChallenge struct {
	Value     string
	ExpiresAt time.Time
}
