package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

var _ Store = (*MemoryStore)(nil)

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
	failNext error
	sessions map[[32]byte]*Session
}

// NewMemoryStore returns a MemoryStore. A nil clock uses RealClock.
// Non-positive idle or absolute durations use the Config defaults (1h and 12h).
func NewMemoryStore(clock Clock, idle, absolute time.Duration, status PrincipalStatus) *MemoryStore {
	if clock == nil {
		clock = RealClock{}
	}
	if idle <= 0 {
		idle = defaultIdleTimeout
	}
	if absolute <= 0 {
		absolute = defaultAbsoluteLifetime
	}
	return &MemoryStore{
		clock:    clock,
		idle:     idle,
		absolute: absolute,
		status:   status,
		sessions: make(map[[32]byte]*Session),
	}
}

// FailNext makes the next Create, Check, CompareRotation, Revoke,
// RevokeAllForUser, RevokeByPublicID, ListForUser, AddChallenge,
// ConsumeChallenge, or BindDevice call return err.
// Used by middleware tests to prove fail-closed 503 handling. A nil err
// clears a pending failure.
func (s *MemoryStore) FailNext(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNext = err
}

func (s *MemoryStore) consumeFailLocked() error {
	err := s.failNext
	s.failNext = nil
	return err
}

// Create stores a new session keyed by SHA-256 of a crypto/rand.Text ID.
func (s *MemoryStore) Create(ctx context.Context, in CreateSession) (string, *Session, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if in.AccountID == "" || in.UserID == "" {
		return "", nil, errAccountUserRequired
	}
	now := s.clock.Now()
	plain := rand.Text()
	publicID := rand.Text()
	rec := &Session{
		IDHash:         hashSessionID(plain),
		PublicID:       publicID,
		AccountID:      in.AccountID,
		UserID:         in.UserID,
		CreatedAt:      now,
		LastSeenAt:     now,
		LastFullSignIn: now,
		UserAgent:      CoarseUserAgent(in.UserAgent),
		Rotation: RotationState{
			CurrentID: rand.Text(),
			CurrentAt: now,
		},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return "", nil, err
	}
	for rec.PublicID == plain || s.publicIDLocked(rec.PublicID) {
		rec.PublicID = rand.Text()
	}
	s.sessions[rec.IDHash] = rec
	return plain, cloneSession(rec), nil
}

// Check returns the session for plainSessionID. Missing records, account or
// user mismatch, idle or absolute timeout, and a disabled principal are
// ErrNoSession. A PrincipalStatus error is returned as-is so callers can fail
// closed.
func (s *MemoryStore) Check(ctx context.Context, plainSessionID, accountID, userID string) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if err := s.consumeFailLocked(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	rec, err := s.lookupLiveLocked(plainSessionID, accountID, userID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	status := s.status
	hash := rec.IDHash
	s.mu.Unlock()

	if status != nil {
		disabled, err := status.Disabled(ctx, accountID, userID)
		if err != nil {
			return nil, err
		}
		if disabled {
			return nil, ErrNoSession
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err = s.lookupLiveLocked(plainSessionID, accountID, userID)
	if err != nil {
		return nil, err
	}
	if rec.IDHash != hash {
		return nil, ErrNoSession
	}
	now := s.clock.Now()
	if now.Sub(rec.LastSeenAt) >= time.Minute {
		rec.LastSeenAt = now
	}
	return cloneSession(rec), nil
}

// CompareRotation is one atomic step under the in-process mutex. It cannot
// provide atomicity across processes; Postgres (#12) and Redis (#13) must
// use SQL/Lua so two app processes cannot both promote the same pending rid.
func (s *MemoryStore) CompareRotation(ctx context.Context, plainSessionID, rid string) (RotationOutcome, error) {
	if err := ctx.Err(); err != nil {
		return RotationOutcome{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return RotationOutcome{}, err
	}
	rec, ok := s.sessions[hashSessionID(plainSessionID)]
	if !ok {
		return RotationOutcome{}, ErrNoSession
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		delete(s.sessions, rec.IDHash)
		return RotationOutcome{}, ErrNoSession
	}
	return s.compareRotationLocked(rec, rid, now)
}

func (s *MemoryStore) compareRotationLocked(rec *Session, rid string, now time.Time) (RotationOutcome, error) {
	switch {
	case rid == rec.Rotation.CurrentID:
		out := RotationOutcome{Status: RotationAccepted}
		if rec.Rotation.PendingID != "" {
			out.IssuePendingToken = true
			out.PendingRID = rec.Rotation.PendingID
			return out, nil
		}
		if now.Sub(rec.Rotation.CurrentAt) >= RotationInterval {
			pending := rand.Text()
			rec.Rotation.PendingID = pending
			out.IssuePendingToken = true
			out.PendingRID = pending
		}
		return out, nil
	case rec.Rotation.PendingID != "" && rid == rec.Rotation.PendingID:
		rec.Rotation.PreviousID = rec.Rotation.CurrentID
		rec.Rotation.PreviousUntil = now.Add(PreviousRIDWindow)
		rec.Rotation.CurrentID = rec.Rotation.PendingID
		rec.Rotation.CurrentAt = now
		rec.Rotation.PendingID = ""
		return RotationOutcome{Status: RotationAccepted}, nil
	case rec.Rotation.PreviousID != "" && rid == rec.Rotation.PreviousID && !now.After(rec.Rotation.PreviousUntil):
		return RotationOutcome{Status: RotationAccepted}, nil
	default:
		delete(s.sessions, rec.IDHash)
		return RotationOutcome{Status: RotationReuse}, nil
	}
}

// Revoke deletes one session by plaintext ID. Unknown IDs succeed so logout
// can still clear cookies.
func (s *MemoryStore) Revoke(ctx context.Context, plainSessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return err
	}
	delete(s.sessions, hashSessionID(plainSessionID))
	return nil
}

// RevokeByPublicID deletes the session with publicID for this account/user.
// Unknown IDs and IDs that belong to another user succeed without error so
// listing UIs can retry. It never looks up a session by its secret ID.
func (s *MemoryStore) RevokeByPublicID(ctx context.Context, accountID, userID, publicID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return err
	}
	if publicID == "" {
		return nil
	}
	for h, rec := range s.sessions {
		if rec.PublicID == publicID && rec.AccountID == accountID && rec.UserID == userID {
			delete(s.sessions, h)
			return nil
		}
	}
	return nil
}

// RevokeAllForUser deletes every session for the account/user pair (sign-out
// everywhere, password/email change, disablement). It does not create a
// replacement session; the caller must Create if the current device should
// stay signed in.
func (s *MemoryStore) RevokeAllForUser(ctx context.Context, accountID, userID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return err
	}
	for h, rec := range s.sessions {
		if rec.AccountID == accountID && rec.UserID == userID {
			delete(s.sessions, h)
		}
	}
	return nil
}

// ListForUser returns listing DTOs for the user's sessions. It never includes
// session IDs or ID hashes. Current is left false; the caller marks the
// request's own session using PublicID.
func (s *MemoryStore) ListForUser(ctx context.Context, accountID, userID string) ([]SessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return nil, err
	}
	now := s.clock.Now()
	var out []SessionInfo
	for _, rec := range s.sessions {
		if rec.AccountID != accountID || rec.UserID != userID {
			continue
		}
		if sessionTimedOut(rec, now, s.idle, s.absolute) {
			delete(s.sessions, rec.IDHash)
			continue
		}
		out = append(out, SessionInfo{
			PublicID:    rec.PublicID,
			CreatedAt:   rec.CreatedAt,
			LastSeenAt:  rec.LastSeenAt,
			UserAgent:   rec.UserAgent,
			DeviceBound: len(rec.Device.PublicKey) > 0,
		})
	}
	return out, nil
}

func (s *MemoryStore) lookupLiveLocked(plainSessionID, accountID, userID string) (*Session, error) {
	rec, ok := s.sessions[hashSessionID(plainSessionID)]
	if !ok {
		return nil, ErrNoSession
	}
	if rec.AccountID != accountID || rec.UserID != userID {
		return nil, ErrNoSession
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		delete(s.sessions, rec.IDHash)
		return nil, ErrNoSession
	}
	return rec, nil
}

const (
	challengeTTL   = 5 * time.Minute
	maxChallenges  = 5
)

var errChallengeInvalid = errors.New("auth: challenge is invalid")
var errDeviceKeyPresent = errors.New("auth: device key already stored")
var errDeviceKeyRequired = errors.New("auth: device public key is required")

// AddChallenge stores a random single-use challenge on the session.
func (s *MemoryStore) AddChallenge(ctx context.Context, plainSessionID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return "", err
	}
	rec, ok := s.sessions[hashSessionID(plainSessionID)]
	if !ok {
		return "", ErrNoSession
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		delete(s.sessions, rec.IDHash)
		return "", ErrNoSession
	}
	ch := rand.Text()
	rec.Device.Challenges = append(rec.Device.Challenges, DeviceChallenge{
		Value:     ch,
		ExpiresAt: now.Add(challengeTTL),
	})
	rec.Device.Challenges = pruneChallenges(rec.Device.Challenges, now)
	return ch, nil
}

// ConsumeChallenge removes an unused, unexpired challenge. Replay and
// expiry fail without affecting other challenges.
func (s *MemoryStore) ConsumeChallenge(ctx context.Context, plainSessionID, challenge string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return err
	}
	if challenge == "" {
		return errChallengeInvalid
	}
	rec, ok := s.sessions[hashSessionID(plainSessionID)]
	if !ok {
		return ErrNoSession
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		delete(s.sessions, rec.IDHash)
		return ErrNoSession
	}
	for i, ch := range rec.Device.Challenges {
		if ch.Value != challenge {
			continue
		}
		rec.Device.Challenges = append(rec.Device.Challenges[:i], rec.Device.Challenges[i+1:]...)
		if !now.Before(ch.ExpiresAt) {
			return errChallengeInvalid
		}
		return nil
	}
	return errChallengeInvalid
}

// BindDevice stores publicKey and a new session_identifier. A second
// call with any key fails and leaves the stored key unchanged.
func (s *MemoryStore) BindDevice(ctx context.Context, plainSessionID string, publicKey []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.consumeFailLocked(); err != nil {
		return "", err
	}
	if len(publicKey) == 0 {
		return "", errDeviceKeyRequired
	}
	rec, ok := s.sessions[hashSessionID(plainSessionID)]
	if !ok {
		return "", ErrNoSession
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		delete(s.sessions, rec.IDHash)
		return "", ErrNoSession
	}
	if len(rec.Device.PublicKey) > 0 {
		return rec.Device.Identifier, errDeviceKeyPresent
	}
	id := rand.Text()
	for id == plainSessionID || id == rec.PublicID {
		id = rand.Text()
	}
	rec.Device.PublicKey = append([]byte(nil), publicKey...)
	rec.Device.BoundAt = now
	rec.Device.Identifier = id
	return id, nil
}

func pruneChallenges(in []DeviceChallenge, now time.Time) []DeviceChallenge {
	var live []DeviceChallenge
	for _, ch := range in {
		if now.Before(ch.ExpiresAt) {
			live = append(live, ch)
		}
	}
	if len(live) > maxChallenges {
		live = append([]DeviceChallenge(nil), live[len(live)-maxChallenges:]...)
	}
	return live
}

func (s *MemoryStore) publicIDLocked(publicID string) bool {
	for _, rec := range s.sessions {
		if rec.PublicID == publicID {
			return true
		}
	}
	return false
}

func sessionTimedOut(rec *Session, now time.Time, idle, absolute time.Duration) bool {
	return now.Sub(rec.LastSeenAt) > idle || now.Sub(rec.CreatedAt) > absolute
}

func (s *MemoryStore) debugHasPlain(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.sessions[hashSessionID(id)]
	return ok
}

func hashSessionID(plain string) [32]byte {
	return sha256.Sum256([]byte(plain))
}

func cloneSession(s *Session) *Session {
	if s == nil {
		return nil
	}
	cp := *s
	if s.Device.PublicKey != nil {
		cp.Device.PublicKey = append([]byte(nil), s.Device.PublicKey...)
	}
	if s.Device.Challenges != nil {
		cp.Device.Challenges = append([]DeviceChallenge(nil), s.Device.Challenges...)
	}
	return &cp
}
