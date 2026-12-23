package auth

import "time"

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
// CompareRotation is added in a later issue; backends persist these fields now.
type RotationState struct {
	CurrentID     string
	CurrentAt     time.Time
	PreviousID    string
	PreviousUntil time.Time
	PendingID     string
}

// DeviceBinding holds Device Bound Session Credentials state from spec §16.
// Zero until a later issue implements registration.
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
