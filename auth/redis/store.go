// Package redis implements auth.Store on Redis using go-redis.
// Connection settings come from the URL passed to Open; there is no default.
// Keys use SHA-256 of the session ID, never the plaintext ID.
//
// The per-user index key hex-encodes account and user ids. RevokeAllForUser
// and ListForUser also read the older plaintext `prefix:user:account:user`
// key so sessions created before that encoding change are still signed out.
package redis

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	errPublicIDTaken  = errors.New("auth/redis: public id taken")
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
		err := s.insertSession(ctx, rec)
		if err == nil {
			return plain, cloneSession(rec), nil
		}
		if errors.Is(err, errPublicIDTaken) {
			rec.PublicID = rand.Text()
			continue
		}
		return "", nil, err
	}
	return "", nil, errQueryFailed
}

func (s *Store) insertSession(ctx context.Context, rec *auth.Session) error {
	raw, err := json.Marshal(toStored(rec))
	if err != nil {
		return errQueryFailed
	}
	hashHex := hex.EncodeToString(rec.IDHash[:])
	ttl := s.absolute.Milliseconds()
	if ttl <= 0 {
		ttl = defaultAbsolute.Milliseconds()
	}
	n, err := createScript.Run(ctx, s.client, []string{
		s.sessionKey(rec.IDHash),
		s.userKey(rec.AccountID, rec.UserID),
		s.publicIndexKey(rec.PublicID),
	}, raw, hashHex, ttl).Int64()
	if err != nil {
		return mapStoreErr(err)
	}
	if n == 0 {
		return errPublicIDTaken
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
	out, err := s.evalStrings(ctx, lastSeenScript, []string{s.sessionKey(rec.IDHash)}, now.UnixMilli(), time.Minute.Milliseconds())
	if err != nil {
		return err
	}
	if len(out) < 1 {
		return errQueryFailed
	}
	switch out[0] {
	case "missing":
		return auth.ErrNoSession
	case "updated":
		rec.LastSeenAt = now
		return nil
	case "unchanged":
		return nil
	default:
		return errQueryFailed
	}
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
	err := deleteScript.Run(ctx, s.client, []string{s.sessionKey(hash)}, s.prefix, hex.EncodeToString(hash[:])).Err()
	if err != nil {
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

// RevokeByPublicID deletes the session with publicID for this account/user.
// Unknown IDs and IDs that belong to another user succeed without error.
func (s *Store) RevokeByPublicID(ctx context.Context, accountID, userID, publicID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if publicID == "" {
		return nil
	}
	err := revokeByPublicScript.Run(ctx, s.client, []string{s.publicIndexKey(publicID)}, s.prefix, accountID, userID).Err()
	if err != nil {
		return mapStoreErr(err)
	}
	return nil
}

// RevokeAllForUser deletes every session for the account/user pair.
func (s *Store) RevokeAllForUser(ctx context.Context, accountID, userID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, key := range []string{s.userKey(accountID, userID), s.legacyUserKey(accountID, userID)} {
		if err := revokeAllScript.Run(ctx, s.client, []string{key}, s.prefix, accountID, userID).Err(); err != nil {
			return mapStoreErr(err)
		}
	}
	return nil
}

// ListForUser returns listing DTOs for the user's sessions. It never includes
// session IDs or ID hashes. Current is left false.
func (s *Store) ListForUser(ctx context.Context, accountID, userID string) ([]auth.SessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	members, err := s.membersUserIndexes(ctx, accountID, userID)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now()
	out := []auth.SessionInfo{}
	for _, hashHex := range members {
		hash, err := parseHashHex(hashHex)
		if err != nil {
			return nil, errQueryFailed
		}
		rec, err := s.load(ctx, hash)
		if err != nil {
			if errors.Is(err, auth.ErrNoSession) {
				if err := s.sremUserIndexes(ctx, accountID, userID, hashHex); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		if rec.AccountID != accountID || rec.UserID != userID {
			continue
		}
		if sessionTimedOut(rec, now, s.idle, s.absolute) {
			if err := s.deleteHash(ctx, hash); err != nil {
				return nil, err
			}
			continue
		}
		out = append(out, auth.SessionInfo{
			PublicID:    rec.PublicID,
			CreatedAt:   rec.CreatedAt,
			LastSeenAt:  rec.LastSeenAt,
			UserAgent:   rec.UserAgent,
			DeviceBound: len(rec.Device.PublicKey) > 0,
		})
	}
	return out, nil
}

// CompareRotation is one atomic Lua EVAL: apply spec §10, write, return.
// Two app processes cannot both promote the same pending rid.
func (s *Store) CompareRotation(ctx context.Context, plainSessionID, rid string) (auth.RotationOutcome, error) {
	if err := ctx.Err(); err != nil {
		return auth.RotationOutcome{}, err
	}
	hash := hashSessionID(plainSessionID)
	now := s.clock.Now()
	out, err := s.evalStrings(ctx, compareRotationScript, []string{s.sessionKey(hash)},
		s.prefix,
		hex.EncodeToString(hash[:]),
		rid,
		now.UnixMilli(),
		s.idle.Milliseconds(),
		s.absolute.Milliseconds(),
		auth.RotationInterval.Milliseconds(),
		auth.PreviousRIDWindow.Milliseconds(),
		rand.Text(),
	)
	if err != nil {
		return auth.RotationOutcome{}, err
	}
	if len(out) < 1 {
		return auth.RotationOutcome{}, errQueryFailed
	}
	switch out[0] {
	case "no_session":
		return auth.RotationOutcome{}, auth.ErrNoSession
	case "reuse":
		return auth.RotationOutcome{Status: auth.RotationReuse}, nil
	case "accepted":
		res := auth.RotationOutcome{Status: auth.RotationAccepted}
		if len(out) >= 2 && out[1] == "1" {
			res.IssuePendingToken = true
			if len(out) >= 3 {
				res.PendingRID = out[2]
			}
		}
		return res, nil
	default:
		return auth.RotationOutcome{}, errQueryFailed
	}
}

// AddChallenge stores a random single-use challenge on the session.
func (s *Store) AddChallenge(ctx context.Context, plainSessionID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	hash := hashSessionID(plainSessionID)
	now := s.clock.Now()
	ch := rand.Text()
	out, err := s.evalStrings(ctx, addChallengeScript, []string{s.sessionKey(hash)},
		s.prefix,
		hex.EncodeToString(hash[:]),
		ch,
		now.UnixMilli(),
		s.idle.Milliseconds(),
		s.absolute.Milliseconds(),
		challengeTTL.Milliseconds(),
		maxChallenges,
	)
	if err != nil {
		return "", err
	}
	if len(out) < 1 {
		return "", errQueryFailed
	}
	switch out[0] {
	case "no_session":
		return "", auth.ErrNoSession
	case "ok":
		if len(out) < 2 || out[1] == "" {
			return "", errQueryFailed
		}
		return out[1], nil
	default:
		return "", errQueryFailed
	}
}

// ConsumeChallenge removes an unused, unexpired challenge. Replay and
// expiry fail without affecting other live challenges. Two processes
// cannot both consume the same value.
func (s *Store) ConsumeChallenge(ctx context.Context, plainSessionID, challenge string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if challenge == "" {
		return auth.ErrChallengeInvalid
	}
	hash := hashSessionID(plainSessionID)
	now := s.clock.Now()
	out, err := s.evalStrings(ctx, consumeChallengeScript, []string{s.sessionKey(hash)},
		s.prefix,
		hex.EncodeToString(hash[:]),
		challenge,
		now.UnixMilli(),
		s.idle.Milliseconds(),
		s.absolute.Milliseconds(),
	)
	if err != nil {
		return err
	}
	if len(out) < 1 {
		return errQueryFailed
	}
	switch out[0] {
	case "no_session":
		return auth.ErrNoSession
	case "invalid":
		return auth.ErrChallengeInvalid
	case "ok":
		return nil
	default:
		return errQueryFailed
	}
}

// BindDevice stores publicKey and a new session_identifier. A second
// call with any key fails and leaves the stored key unchanged.
func (s *Store) BindDevice(ctx context.Context, plainSessionID string, publicKey []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(publicKey) == 0 {
		return "", auth.ErrDeviceKeyRequired
	}
	hash := hashSessionID(plainSessionID)
	now := s.clock.Now()
	keyB64 := base64.StdEncoding.EncodeToString(publicKey)
	hashHex := hex.EncodeToString(hash[:])
	for i := 0; i < publicIDAttempts; i++ {
		id := rand.Text()
		for id == plainSessionID {
			id = rand.Text()
		}
		out, err := s.evalStrings(ctx, bindDeviceScript, []string{s.sessionKey(hash)},
			s.prefix,
			hashHex,
			keyB64,
			now.UnixMilli(),
			s.idle.Milliseconds(),
			s.absolute.Milliseconds(),
			id,
		)
		if err != nil {
			return "", err
		}
		if len(out) < 1 {
			return "", errQueryFailed
		}
		ident := ""
		if len(out) >= 2 {
			ident = out[1]
		}
		switch out[0] {
		case "no_session":
			return "", auth.ErrNoSession
		case "present":
			return ident, auth.ErrDeviceKeyPresent
		case "retry":
			continue
		case "ok":
			if ident == "" {
				return "", errQueryFailed
			}
			return ident, nil
		default:
			return "", errQueryFailed
		}
	}
	return "", errQueryFailed
}

func (s *Store) evalStrings(ctx context.Context, script *goredis.Script, keys []string, args ...any) ([]string, error) {
	res, err := script.Run(ctx, s.client, keys, args...).Slice()
	if err != nil {
		return nil, mapStoreErr(err)
	}
	out := make([]string, len(res))
	for i, v := range res {
		switch t := v.(type) {
		case string:
			out[i] = t
		case []byte:
			out[i] = string(t)
		case int64:
			out[i] = fmt.Sprintf("%d", t)
		case nil:
			out[i] = ""
		default:
			out[i] = fmt.Sprint(t)
		}
	}
	return out, nil
}

func (s *Store) sessionKey(hash [32]byte) string {
	return s.prefix + ":session:" + hex.EncodeToString(hash[:])
}

func (s *Store) userKey(accountID, userID string) string {
	// Hex-encode each id so ':' (or any other byte) in account or user
	// cannot alias another principal's index key.
	return s.prefix + ":user:" + hex.EncodeToString([]byte(accountID)) + ":" + hex.EncodeToString([]byte(userID))
}

// legacyUserKey is the pre-hex index used before account and user ids
// were encoded. RevokeAllForUser still wipes this key.
func (s *Store) legacyUserKey(accountID, userID string) string {
	return s.prefix + ":user:" + accountID + ":" + userID
}

func (s *Store) membersUserIndexes(ctx context.Context, accountID, userID string) ([]string, error) {
	seen := map[string]struct{}{}
	var out []string
	for _, key := range []string{s.userKey(accountID, userID), s.legacyUserKey(accountID, userID)} {
		members, err := s.client.SMembers(ctx, key).Result()
		if err != nil {
			return nil, mapStoreErr(err)
		}
		for _, m := range members {
			if _, ok := seen[m]; ok {
				continue
			}
			seen[m] = struct{}{}
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *Store) sremUserIndexes(ctx context.Context, accountID, userID, hashHex string) error {
	for _, key := range []string{s.userKey(accountID, userID), s.legacyUserKey(accountID, userID)} {
		if err := s.client.SRem(ctx, key, hashHex).Err(); err != nil {
			return mapStoreErr(err)
		}
	}
	return nil
}

func (s *Store) publicIndexKey(publicID string) string {
	return s.prefix + ":public:" + publicID
}

func parseHashHex(s string) ([32]byte, error) {
	var hash [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return hash, errQueryFailed
	}
	copy(hash[:], b)
	return hash, nil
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
