package auth

import "time"

const (
	// RotationInterval is how long a current rotation ID is used before
	// a pending ID is issued.
	RotationInterval = 10 * time.Minute
	// PreviousRIDWindow is how long the previous rotation ID remains
	// valid after a pending ID is promoted.
	PreviousRIDWindow = 60 * time.Second
)

// RotationStatus is the result of Store.CompareRotation.
type RotationStatus int

const (
	// RotationAccepted means the presented rid is current, pending, or
	// previous within the overlap window.
	RotationAccepted RotationStatus = iota
	// RotationReuse means the presented rid is not in the rotation set.
	// The session is revoked in the same critical section.
	RotationReuse
)

// RotationOutcome is returned by Store.CompareRotation. When Status is
// RotationAccepted and IssuePendingToken is true, middleware must Set-Cookie
// a JWT whose rid is PendingRID (the same pending ID every time until
// promotion) and whose exp is the original session expiry.
type RotationOutcome struct {
	Status            RotationStatus
	IssuePendingToken bool
	PendingRID        string
}
