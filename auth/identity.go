package auth

import (
	"context"
	"errors"
	"sync"
)

// ErrIdentityNotLinked is returned by IdentityLookup.Find when no account
// is stored for the issuer and subject pair.
var ErrIdentityNotLinked = errors.New("auth: identity is not linked")

// ErrIdentityExists is returned by IdentityLookup.Link when the issuer and
// subject pair is already linked to a different account or user.
var ErrIdentityExists = errors.New("auth: identity is already linked")

var errIdentityPairRequired = errors.New("auth: issuer and subject are required")
var errIdentityAccountUserRequired = errors.New("auth: account id and user id are required")

// IdentityLookup resolves a host account from an OpenID Connect issuer and
// subject. Implementations MUST key only on the exact (iss, sub) pair and
// MUST NOT look up, link, or create principals from other token claims.
type IdentityLookup interface {
	Find(ctx context.Context, iss, sub string) (accountID, userID string, err error)
	Link(ctx context.Context, accountID, userID, iss, sub string) error
}

// MemoryIdentity is an in-memory IdentityLookup for tests and single-process
// development. It is not shared across processes. (iss, sub) is unique.
type MemoryIdentity struct {
	mu      sync.Mutex
	records map[identityKey]identityRecord
}

type identityKey struct {
	iss string
	sub string
}

type identityRecord struct {
	AccountID string
	UserID    string
}

// NewMemoryIdentity returns an empty MemoryIdentity.
func NewMemoryIdentity() *MemoryIdentity {
	return &MemoryIdentity{records: make(map[identityKey]identityRecord)}
}

// Find returns the account and user stored for iss and sub.
func (m *MemoryIdentity) Find(ctx context.Context, iss, sub string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if iss == "" || sub == "" {
		return "", "", errIdentityPairRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[identityKey{iss: iss, sub: sub}]
	if !ok {
		return "", "", ErrIdentityNotLinked
	}
	return rec.AccountID, rec.UserID, nil
}

// Link stores (iss, sub) → (accountID, userID). A second link of the same
// pair to the same principal succeeds. A second link to a different
// principal returns ErrIdentityExists.
func (m *MemoryIdentity) Link(ctx context.Context, accountID, userID, iss, sub string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if iss == "" || sub == "" {
		return errIdentityPairRequired
	}
	if accountID == "" || userID == "" {
		return errIdentityAccountUserRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := identityKey{iss: iss, sub: sub}
	if existing, ok := m.records[key]; ok {
		if existing.AccountID == accountID && existing.UserID == userID {
			return nil
		}
		return ErrIdentityExists
	}
	m.records[key] = identityRecord{AccountID: accountID, UserID: userID}
	return nil
}
