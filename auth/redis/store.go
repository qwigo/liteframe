// Package redis implements auth.Store on Redis using go-redis.
// Connection settings come from the URL passed to Open; there is no default.
// Keys use SHA-256 of the session ID, never the plaintext ID.
package redis

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/qwigo/liteframe/auth"
	goredis "github.com/redis/go-redis/v9"
)

const (
	defaultIdle      = time.Hour
	defaultAbsolute  = 12 * time.Hour
	challengeTTL     = 5 * time.Minute
	maxChallenges    = 5
	publicIDAttempts = 8
	defaultPrefix    = "liteframe"
)

var (
	errURLRequired    = errors.New("auth/redis: URL is required")
	errConnectFailed  = errors.New("auth/redis: connect failed")
	errAccountUserReq = errors.New("auth: account id and user id are required")
	errQueryFailed    = errors.New("auth/redis: query failed")
)

// Store is a Redis auth.Store. Session keys are hashes of the plaintext
// ID. Mutations that must be atomic across processes use Lua.
type Store struct {
	client   *goredis.Client
	clock    auth.Clock
	idle     time.Duration
	absolute time.Duration
	status   auth.PrincipalStatus
	prefix   string
}

// Open connects to Redis using rawURL. There is no default URL; empty or
// invalid values return an error. A nil clock uses auth.RealClock.
// Non-positive idle or absolute durations use the Config defaults (1h and 12h).
func Open(ctx context.Context, rawURL string, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) (*Store, error) {
	return open(ctx, rawURL, defaultPrefix, clk, idle, absolute, status)
}

func open(ctx context.Context, rawURL, prefix string, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errURLRequired
	}
	opt, err := goredis.ParseURL(rawURL)
	if err != nil {
		return nil, errConnectFailed
	}
	client := goredis.NewClient(opt)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, errConnectFailed
	}
	if clk == nil {
		clk = auth.RealClock{}
	}
	if idle <= 0 {
		idle = defaultIdle
	}
	if absolute <= 0 {
		absolute = defaultAbsolute
	}
	if prefix == "" {
		prefix = defaultPrefix
	}
	return &Store{
		client:   client,
		clock:    clk,
		idle:     idle,
		absolute: absolute,
		status:   status,
		prefix:   prefix,
	}, nil
}

// Close closes the Redis client.
func (s *Store) Close() {
	if s != nil && s.client != nil {
		_ = s.client.Close()
	}
}

// Create stores a new session keyed by SHA-256 of a crypto/rand.Text ID.
func (s *Store) Create(ctx context.Context, in auth.CreateSession) (string, *auth.Session, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if in.AccountID == "" || in.UserID == "" {
		return "", nil, errAccountUserReq
	}
	now := s.clock.Now()
	plain := rand.Text()
	rec := &auth.Session{
		IDHash:         hashSessionID(plain),
		PublicID:       rand.Text(),
		AccountID:      in.AccountID,
		UserID:         in.UserID,
		CreatedAt:      now,
		LastSeenAt:     now,
		LastFullSignIn: now,
		UserAgent:      auth.CoarseUserAgent(in.UserAgent),
		Rotation: auth.RotationState{
			CurrentID: rand.Text(),
			CurrentAt: now,
		},
	}
	for i := 0; i < publicIDAttempts; i++ {
		if rec.PublicID == plain {
			rec.PublicID = rand.Text()
			continue
		}
		if err := s.insertSession(ctx, rec); err != nil {
			return "", nil, err
		}
		return plain, cloneSession(rec), nil
	}
	return "", nil, errQueryFailed
}

func (s *Store) insertSession(ctx context.Context, rec *auth.Session) error {
	raw, err := json.Marshal(toStored(rec))
	if err != nil {
		return errQueryFailed
	}
	key := s.sessionKey(rec.IDHash)
	ttl := s.absolute
	if ttl <= 0 {
		ttl = defaultAbsolute
	}
	if err := s.client.Set(ctx, key, raw, ttl).Err(); err != nil {
		return mapStoreErr(err)
	}
	return nil
}

// Check returns the session for plainSessionID. Missing records, account or
// user mismatch, idle or absolute timeout, and a disabled principal are
// ErrNoSession. A PrincipalStatus error is returned as-is so callers can fail
// closed. Query failures are not converted to ErrNoSession.
func (s *Store) Check(ctx context.Context, plainSessionID, accountID, userID string) (*auth.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hash := hashSessionID(plainSessionID)
	rec, err := s.loadLive(ctx, hash, accountID, userID)
	if err != nil {
		return nil, err
	}
	if s.status != nil {
		disabled, err := s.status.Disabled(ctx, accountID, userID)
		if err != nil {
			return nil, err
		}
		if disabled {
			return nil, auth.ErrNoSession
		}
		rec, err = s.loadLive(ctx, hash, accountID, userID)
		if err != nil {
			return nil, err
		}
	}
	now := s.clock.Now()
	if now.Sub(rec.LastSeenAt) >= time.Minute {
		if err := s.touchLastSeen(ctx, rec, now); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

func (s *Store) touchLastSeen(ctx context.Context, rec *auth.Session, now time.Time) error {
	cutoff := now.Add(-time.Minute)
	if rec.LastSeenAt.After(cutoff) {
		return nil
	}
	rec.LastSeenAt = now
	raw, err := json.Marshal(toStored(rec))
	if err != nil {
		return errQueryFailed
	}
	if err := s.client.Set(ctx, s.sessionKey(rec.IDHash), raw, s.absolute).Err(); err != nil {
		return mapStoreErr(err)
	}
	return nil
}

func (s *Store) loadLive(ctx context.Context, hash [32]byte, accountID, userID string) (*auth.Session, error) {
	rec, err := s.load(ctx, hash)
	if err != nil {
		return nil, err
	}
	if rec.AccountID != accountID || rec.UserID != userID {
		return nil, auth.ErrNoSession
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		if err := s.deleteHash(ctx, hash); err != nil {
			return nil, err
		}
		return nil, auth.ErrNoSession
	}
	return rec, nil
}

func (s *Store) load(ctx context.Context, hash [32]byte) (*auth.Session, error) {
	raw, err := s.client.Get(ctx, s.sessionKey(hash)).Bytes()
	if err != nil {
		return nil, mapStoreErr(err)
	}
	rec, err := fromStored(hash, raw)
	if err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *Store) deleteHash(ctx context.Context, hash [32]byte) error {
	if err := s.client.Del(ctx, s.sessionKey(hash)).Err(); err != nil {
		return mapStoreErr(err)
	}
	return nil
}

// Revoke deletes one session by plaintext ID. Unknown IDs succeed so logout
// can still clear cookies.
func (s *Store) Revoke(ctx context.Context, plainSessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.deleteHash(ctx, hashSessionID(plainSessionID))
}

// RevokeByPublicID is implemented with indexes in a later commit.
func (s *Store) RevokeByPublicID(ctx context.Context, accountID, userID, publicID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errQueryFailed
}

// RevokeAllForUser is implemented with indexes in a later commit.
func (s *Store) RevokeAllForUser(ctx context.Context, accountID, userID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errQueryFailed
}

// ListForUser is implemented with indexes in a later commit.
func (s *Store) ListForUser(ctx context.Context, accountID, userID string) ([]auth.SessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errQueryFailed
}

// CompareRotation is implemented with Lua in a later commit.
func (s *Store) CompareRotation(ctx context.Context, plainSessionID, rid string) (auth.RotationOutcome, error) {
	if err := ctx.Err(); err != nil {
		return auth.RotationOutcome{}, err
	}
	return auth.RotationOutcome{}, errQueryFailed
}

// AddChallenge is implemented with Lua in a later commit.
func (s *Store) AddChallenge(ctx context.Context, plainSessionID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", errQueryFailed
}

// ConsumeChallenge is implemented with Lua in a later commit.
func (s *Store) ConsumeChallenge(ctx context.Context, plainSessionID, challenge string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errQueryFailed
}

// BindDevice is implemented with Lua in a later commit.
func (s *Store) BindDevice(ctx context.Context, plainSessionID string, publicKey []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", errQueryFailed
}

func (s *Store) sessionKey(hash [32]byte) string {
	return s.prefix + ":session:" + hex.EncodeToString(hash[:])
}

func mapStoreErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, goredis.Nil) {
		return auth.ErrNoSession
	}
	return errQueryFailed
}

func sessionTimedOut(rec *auth.Session, now time.Time, idle, absolute time.Duration) bool {
	return now.Sub(rec.LastSeenAt) > idle || now.Sub(rec.CreatedAt) > absolute
}

func hashSessionID(plain string) [32]byte {
	return sha256.Sum256([]byte(plain))
}

func cloneSession(s *auth.Session) *auth.Session {
	if s == nil {
		return nil
	}
	cp := *s
	if s.Device.PublicKey != nil {
		cp.Device.PublicKey = append([]byte(nil), s.Device.PublicKey...)
	}
	if s.Device.Challenges != nil {
		cp.Device.Challenges = append([]auth.DeviceChallenge(nil), s.Device.Challenges...)
	}
	return &cp
}

type storedSession struct {
	PublicID         string            `json:"public_id"`
	AccountID        string            `json:"account_id"`
	UserID           string            `json:"user_id"`
	CreatedAtMs      int64             `json:"created_at_ms"`
	LastSeenAtMs     int64             `json:"last_seen_at_ms"`
	LastFullSignInMs int64             `json:"last_full_sign_in_ms"`
	UserAgent        string            `json:"user_agent,omitempty"`
	CurrentRID       string            `json:"current_rid"`
	CurrentRIDAtMs   int64             `json:"current_rid_at_ms"`
	PreviousRID      string            `json:"previous_rid,omitempty"`
	PreviousUntilMs  int64             `json:"previous_rid_until_ms,omitempty"`
	PendingRID       string            `json:"pending_rid,omitempty"`
	DevicePubkey     []byte            `json:"device_pubkey,omitempty"`
	DeviceBoundAtMs  int64             `json:"device_bound_at_ms,omitempty"`
	DeviceIdent      string            `json:"device_session_identifier,omitempty"`
	Challenges       []storedChallenge `json:"challenges,omitempty"`
}

type storedChallenge struct {
	Value       string `json:"value"`
	ExpiresAtMs int64  `json:"expires_at_ms"`
}

func toStored(rec *auth.Session) storedSession {
	out := storedSession{
		PublicID:         rec.PublicID,
		AccountID:        rec.AccountID,
		UserID:           rec.UserID,
		CreatedAtMs:      rec.CreatedAt.UnixMilli(),
		LastSeenAtMs:     rec.LastSeenAt.UnixMilli(),
		LastFullSignInMs: rec.LastFullSignIn.UnixMilli(),
		UserAgent:        rec.UserAgent,
		CurrentRID:       rec.Rotation.CurrentID,
		CurrentRIDAtMs:   rec.Rotation.CurrentAt.UnixMilli(),
		PreviousRID:      rec.Rotation.PreviousID,
		PendingRID:       rec.Rotation.PendingID,
		DevicePubkey:     rec.Device.PublicKey,
		DeviceIdent:      rec.Device.Identifier,
	}
	if !rec.Rotation.PreviousUntil.IsZero() {
		out.PreviousUntilMs = rec.Rotation.PreviousUntil.UnixMilli()
	}
	if !rec.Device.BoundAt.IsZero() {
		out.DeviceBoundAtMs = rec.Device.BoundAt.UnixMilli()
	}
	if len(rec.Device.Challenges) > 0 {
		out.Challenges = make([]storedChallenge, len(rec.Device.Challenges))
		for i, ch := range rec.Device.Challenges {
			out.Challenges[i] = storedChallenge{Value: ch.Value, ExpiresAtMs: ch.ExpiresAt.UnixMilli()}
		}
	}
	return out
}

func fromStored(hash [32]byte, raw []byte) (*auth.Session, error) {
	var in storedSession
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errQueryFailed
	}
	rec := &auth.Session{
		IDHash:         hash,
		PublicID:       in.PublicID,
		AccountID:      in.AccountID,
		UserID:         in.UserID,
		CreatedAt:      time.UnixMilli(in.CreatedAtMs).UTC(),
		LastSeenAt:     time.UnixMilli(in.LastSeenAtMs).UTC(),
		LastFullSignIn: time.UnixMilli(in.LastFullSignInMs).UTC(),
		UserAgent:      in.UserAgent,
		Rotation: auth.RotationState{
			CurrentID:  in.CurrentRID,
			CurrentAt:  time.UnixMilli(in.CurrentRIDAtMs).UTC(),
			PreviousID: in.PreviousRID,
			PendingID:  in.PendingRID,
		},
		Device: auth.DeviceBinding{
			PublicKey:  in.DevicePubkey,
			Identifier: in.DeviceIdent,
		},
	}
	if in.PreviousUntilMs != 0 {
		rec.Rotation.PreviousUntil = time.UnixMilli(in.PreviousUntilMs).UTC()
	}
	if in.DeviceBoundAtMs != 0 {
		rec.Device.BoundAt = time.UnixMilli(in.DeviceBoundAtMs).UTC()
	}
	if len(in.Challenges) > 0 {
		rec.Device.Challenges = make([]auth.DeviceChallenge, len(in.Challenges))
		for i, ch := range in.Challenges {
			rec.Device.Challenges[i] = auth.DeviceChallenge{
				Value:     ch.Value,
				ExpiresAt: time.UnixMilli(ch.ExpiresAtMs).UTC(),
			}
		}
	}
	return rec, nil
}
