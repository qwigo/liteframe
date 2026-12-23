package auth

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"
)

const (
	// OAuthFlowTTL is the lifetime of an unfinished authorization flow
	// and of the __Host-oauth-tx cookie.
	OAuthFlowTTL = 10 * time.Minute
	// OAuthMaxFlowsPerIP is the maximum number of unfinished flows from
	// one client address. Further starts return 429.
	OAuthMaxFlowsPerIP = 10
)

// Flow is a one-time OAuth authorization in progress. It is stored under
// SHA-256 of a random ID; only that ID is sent to the browser.
type Flow struct {
	Provider   string
	Next       string
	Verifier   string
	Nonce      string
	State      string
	ExpiresAt  time.Time
	ClientIP   string
	Reauth     bool
	Invitation string
}

// FlowStore persists unfinished OAuth flows. Take is atomic get-and-delete.
type FlowStore interface {
	Save(ctx context.Context, plainID string, flow Flow) error
	Take(ctx context.Context, plainID string) (flow Flow, ok bool, err error)
	CountUnfinished(ctx context.Context, clientIP string) (int, error)
}

// MemoryFlowStore is an in-memory FlowStore for tests and single-process
// development. It is not shared across processes.
type MemoryFlowStore struct {
	mu    sync.Mutex
	clock Clock
	flows map[[32]byte]Flow
}

// NewMemoryFlowStore returns a MemoryFlowStore. A nil clock uses RealClock.
func NewMemoryFlowStore(clock Clock) *MemoryFlowStore {
	if clock == nil {
		clock = RealClock{}
	}
	return &MemoryFlowStore{
		clock: clock,
		flows: make(map[[32]byte]Flow),
	}
}

// Save stores flow under SHA-256 of plainID.
func (s *MemoryFlowStore) Save(ctx context.Context, plainID string, flow Flow) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := sha256.Sum256([]byte(plainID))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows[key] = flow
	return nil
}

// Take returns and deletes the flow for plainID. Missing or expired flows
// return ok=false.
func (s *MemoryFlowStore) Take(ctx context.Context, plainID string) (Flow, bool, error) {
	if err := ctx.Err(); err != nil {
		return Flow{}, false, err
	}
	key := sha256.Sum256([]byte(plainID))
	s.mu.Lock()
	defer s.mu.Unlock()
	flow, ok := s.flows[key]
	if !ok {
		return Flow{}, false, nil
	}
	delete(s.flows, key)
	if s.expired(flow) {
		return Flow{}, false, nil
	}
	return flow, true, nil
}

// CountUnfinished returns non-expired flows for clientIP and drops expired
// entries.
func (s *MemoryFlowStore) CountUnfinished(ctx context.Context, clientIP string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, flow := range s.flows {
		if s.expired(flow) {
			delete(s.flows, k)
			continue
		}
		if flow.ClientIP == clientIP {
			n++
		}
	}
	return n, nil
}

func (s *MemoryFlowStore) expired(flow Flow) bool {
	if flow.ExpiresAt.IsZero() {
		return false
	}
	return !s.clock.Now().Before(flow.ExpiresAt)
}

type flowLimitSaver interface {
	SaveUnderLimit(ctx context.Context, plainID string, flow Flow, limit int) (accepted bool, err error)
}

// SaveUnderLimit stores flow if clientIP has fewer than limit unfinished
// flows. The count and insert run under one lock.
func (s *MemoryFlowStore) SaveUnderLimit(ctx context.Context, plainID string, flow Flow, limit int) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := sha256.Sum256([]byte(plainID))
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, existing := range s.flows {
		if s.expired(existing) {
			delete(s.flows, k)
			continue
		}
		if existing.ClientIP == flow.ClientIP {
			n++
		}
	}
	if limit > 0 && n >= limit {
		return false, nil
	}
	s.flows[key] = flow
	return true, nil
}

func saveFlowUnderLimit(ctx context.Context, store FlowStore, plainID string, flow Flow, limit int) (bool, error) {
	if saver, ok := store.(flowLimitSaver); ok {
		return saver.SaveUnderLimit(ctx, plainID, flow, limit)
	}
	n, err := store.CountUnfinished(ctx, flow.ClientIP)
	if err != nil {
		return false, err
	}
	if limit > 0 && n >= limit {
		return false, nil
	}
	if err := store.Save(ctx, plainID, flow); err != nil {
		return false, err
	}
	return true, nil
}
