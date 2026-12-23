package auth

import (
	"context"
	"errors"
	"sync"
	"time"
)

// MemoryStore is an in-memory Store for tests and single-process development
// only. Mutations are guarded by an in-process mutex; it cannot provide
// atomicity across processes. Production hosts should use a Postgres or Redis
// Store.
type MemoryStore struct {
	mu       sync.Mutex
	clock    Clock
	idle     time.Duration
	absolute time.Duration
	status   PrincipalStatus
	sessions map[[32]byte]*Session
}

// NewMemoryStore returns a MemoryStore. A nil clock uses RealClock. Zero idle
// or absolute durations use the Config defaults (1h and 12h).
func NewMemoryStore(clock Clock, idle, absolute time.Duration, status PrincipalStatus) *MemoryStore {
	return &MemoryStore{
		clock:    clock,
		idle:     idle,
		absolute: absolute,
		status:   status,
		sessions: make(map[[32]byte]*Session),
	}
}

func (s *MemoryStore) Create(ctx context.Context, in CreateSession) (string, *Session, error) {
	return "", nil, errors.New("auth: not implemented")
}

func (s *MemoryStore) Check(ctx context.Context, plainSessionID, accountID, userID string) (*Session, error) {
	return nil, errors.New("auth: not implemented")
}

func (s *MemoryStore) Revoke(ctx context.Context, plainSessionID string) error {
	return errors.New("auth: not implemented")
}

func (s *MemoryStore) RevokeAllForUser(ctx context.Context, accountID, userID string) error {
	return errors.New("auth: not implemented")
}

func (s *MemoryStore) ListForUser(ctx context.Context, accountID, userID string) ([]SessionInfo, error) {
	return nil, errors.New("auth: not implemented")
}

func (s *MemoryStore) debugHasPlain(id string) bool {
	return false
}
