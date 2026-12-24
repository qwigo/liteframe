package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/qwigo/liteframe/auth"
)

const (
	defaultIdle      = time.Hour
	defaultAbsolute  = 12 * time.Hour
	challengeTTL     = 5 * time.Minute
	maxChallenges    = 5
	publicIDAttempts = 8
)

var (
	errDSNRequired    = errors.New("auth/postgres: DSN is required")
	errConnectFailed  = errors.New("auth/postgres: connect failed")
	errAccountUserReq = errors.New("auth: account id and user id are required")
	errSchemaApply    = errors.New("auth/postgres: apply schema failed")
	errQueryFailed    = errors.New("auth/postgres: query failed")
)

// Store is a Postgres auth.Store. Mutations use SQL (transactions and
// conditional writes) so two app processes cannot both promote the same
// pending rid. A mutex is not the only guard.
type Store struct {
	pool     *pgxpool.Pool
	clock    auth.Clock
	idle     time.Duration
	absolute time.Duration
	status   auth.PrincipalStatus
}

// Open connects to Postgres using dsn. There is no default DSN; empty or
// invalid values return an error. A nil clock uses auth.RealClock.
// Non-positive idle or absolute durations use the Config defaults (1h and 12h).
// Hosts apply schema.sql themselves (or call ApplySchema).
func Open(ctx context.Context, dsn string, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) (*Store, error) {
	return open(ctx, dsn, "", clk, idle, absolute, status)
}

func open(ctx context.Context, dsn, schema string, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, errDSNRequired
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errConnectFailed
	}
	if schema != "" {
		ident := pgx.Identifier{schema}.Sanitize()
		cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, "SET search_path TO "+ident)
			return err
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errConnectFailed
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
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
	return &Store{
		pool:     pool,
		clock:    clk,
		idle:     idle,
		absolute: absolute,
		status:   status,
	}, nil
}

// ApplySchema creates the sessions table and indexes from schema.sql.
func (s *Store) ApplySchema(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return errQueryFailed
	}
	if _, err := s.pool.Exec(ctx, schemaSQL); err != nil {
		return errSchemaApply
	}
	return nil
}

// Close closes the connection pool.
func (s *Store) Close() {
	if s != nil && s.pool != nil {
		s.pool.Close()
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
		if isUniqueViolation(err) {
			rec.PublicID = rand.Text()
			continue
		}
		return "", nil, mapStoreErr(err)
	}
	return "", nil, errQueryFailed
}

func (s *Store) insertSession(ctx context.Context, rec *auth.Session) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions (
			id_hash, public_id, account_id, user_id,
			created_at, last_seen_at, last_full_sign_in_at, user_agent,
			current_rid, current_rid_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, rec.IDHash[:], rec.PublicID, rec.AccountID, rec.UserID,
		rec.CreatedAt, rec.LastSeenAt, rec.LastFullSignIn, rec.UserAgent,
		rec.Rotation.CurrentID, rec.Rotation.CurrentAt)
	return err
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
		tag, err := s.pool.Exec(ctx, `
			UPDATE sessions
			SET last_seen_at = $2
			WHERE id_hash = $1 AND last_seen_at <= $3
		`, hash[:], now, now.Add(-time.Minute))
		if err != nil {
			return nil, mapStoreErr(err)
		}
		if tag.RowsAffected() > 0 {
			rec.LastSeenAt = now
		}
	}
	return rec, nil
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
	rec, err := scanSession(s.pool.QueryRow(ctx, selectSessionSQL, hash[:]))
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return rec, nil
}

func (s *Store) deleteHash(ctx context.Context, hash [32]byte) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, hash[:]); err != nil {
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
	_, err := s.pool.Exec(ctx, `
		DELETE FROM sessions
		WHERE public_id = $1 AND account_id = $2 AND user_id = $3
	`, publicID, accountID, userID)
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
	_, err := s.pool.Exec(ctx, `
		DELETE FROM sessions WHERE account_id = $1 AND user_id = $2
	`, accountID, userID)
	if err != nil {
		return mapStoreErr(err)
	}
	return nil
}

// ListForUser returns listing DTOs for the user's sessions. It never includes
// session IDs or ID hashes. Current is left false.
func (s *Store) ListForUser(ctx context.Context, accountID, userID string) ([]auth.SessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id_hash, public_id, created_at, last_seen_at, user_agent, device_pubkey
		FROM sessions
		WHERE account_id = $1 AND user_id = $2
	`, accountID, userID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	defer rows.Close()

	now := s.clock.Now()
	var out []auth.SessionInfo
	var expired [][]byte
	for rows.Next() {
		var (
			idHash     []byte
			publicID   string
			createdAt  time.Time
			lastSeenAt time.Time
			userAgent  string
			pubkey     []byte
		)
		if err := rows.Scan(&idHash, &publicID, &createdAt, &lastSeenAt, &userAgent, &pubkey); err != nil {
			return nil, mapStoreErr(err)
		}
		rec := &auth.Session{CreatedAt: createdAt, LastSeenAt: lastSeenAt}
		if sessionTimedOut(rec, now, s.idle, s.absolute) {
			expired = append(expired, idHash)
			continue
		}
		out = append(out, auth.SessionInfo{
			PublicID:    publicID,
			CreatedAt:   createdAt,
			LastSeenAt:  lastSeenAt,
			UserAgent:   userAgent,
			DeviceBound: len(pubkey) > 0,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, mapStoreErr(err)
	}
	for _, h := range expired {
		if _, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, h); err != nil {
			return nil, mapStoreErr(err)
		}
	}
	if out == nil {
		out = []auth.SessionInfo{}
	}
	return out, nil
}

// CompareRotation is one atomic SQL transaction: SELECT FOR UPDATE, apply
// spec §10, UPDATE, COMMIT. Two app processes cannot both promote the same
// pending rid.
func (s *Store) CompareRotation(ctx context.Context, plainSessionID, rid string) (auth.RotationOutcome, error) {
	if err := ctx.Err(); err != nil {
		return auth.RotationOutcome{}, err
	}
	hash := hashSessionID(plainSessionID)
	tx, err := s.begin(ctx)
	if err != nil {
		return auth.RotationOutcome{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()

	rec, err := s.loadForUpdate(ctx, tx, hash)
	if err != nil {
		return auth.RotationOutcome{}, err
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		if err := deleteHashTx(ctx, tx, hash); err != nil {
			return auth.RotationOutcome{}, err
		}
		if err := commit(ctx, tx, &committed); err != nil {
			return auth.RotationOutcome{}, err
		}
		return auth.RotationOutcome{}, auth.ErrNoSession
	}

	out, drop := applyRotation(rec, rid, now)
	if drop {
		if err := deleteHashTx(ctx, tx, hash); err != nil {
			return auth.RotationOutcome{}, err
		}
		if err := commit(ctx, tx, &committed); err != nil {
			return auth.RotationOutcome{}, err
		}
		return out, nil
	}
	if err := updateRotationTx(ctx, tx, rec); err != nil {
		return auth.RotationOutcome{}, err
	}
	if err := commit(ctx, tx, &committed); err != nil {
		return auth.RotationOutcome{}, err
	}
	return out, nil
}

func applyRotation(rec *auth.Session, rid string, now time.Time) (auth.RotationOutcome, bool) {
	switch {
	case rid == rec.Rotation.CurrentID:
		out := auth.RotationOutcome{Status: auth.RotationAccepted}
		if rec.Rotation.PendingID != "" {
			out.IssuePendingToken = true
			out.PendingRID = rec.Rotation.PendingID
			return out, false
		}
		if now.Sub(rec.Rotation.CurrentAt) >= auth.RotationInterval {
			pending := rand.Text()
			rec.Rotation.PendingID = pending
			out.IssuePendingToken = true
			out.PendingRID = pending
		}
		return out, false
	case rec.Rotation.PendingID != "" && rid == rec.Rotation.PendingID:
		rec.Rotation.PreviousID = rec.Rotation.CurrentID
		rec.Rotation.PreviousUntil = now.Add(auth.PreviousRIDWindow)
		rec.Rotation.CurrentID = rec.Rotation.PendingID
		rec.Rotation.CurrentAt = now
		rec.Rotation.PendingID = ""
		return auth.RotationOutcome{Status: auth.RotationAccepted}, false
	case rec.Rotation.PreviousID != "" && rid == rec.Rotation.PreviousID && !now.After(rec.Rotation.PreviousUntil):
		return auth.RotationOutcome{Status: auth.RotationAccepted}, false
	default:
		return auth.RotationOutcome{Status: auth.RotationReuse}, true
	}
}

// AddChallenge stores a random single-use challenge on the session.
func (s *Store) AddChallenge(ctx context.Context, plainSessionID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	hash := hashSessionID(plainSessionID)
	tx, err := s.begin(ctx)
	if err != nil {
		return "", err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	rec, err := s.loadForUpdate(ctx, tx, hash)
	if err != nil {
		return "", err
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		if err := deleteHashTx(ctx, tx, hash); err != nil {
			return "", err
		}
		if err := commit(ctx, tx, &committed); err != nil {
			return "", err
		}
		return "", auth.ErrNoSession
	}
	ch := rand.Text()
	rec.Device.Challenges = append(rec.Device.Challenges, auth.DeviceChallenge{
		Value:     ch,
		ExpiresAt: now.Add(challengeTTL),
	})
	rec.Device.Challenges = pruneChallenges(rec.Device.Challenges, now)
	if err := updateChallengesTx(ctx, tx, hash, rec.Device.Challenges); err != nil {
		return "", err
	}
	if err := commit(ctx, tx, &committed); err != nil {
		return "", err
	}
	return ch, nil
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
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	rec, err := s.loadForUpdate(ctx, tx, hash)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		if err := deleteHashTx(ctx, tx, hash); err != nil {
			return err
		}
		if err := commit(ctx, tx, &committed); err != nil {
			return err
		}
		return auth.ErrNoSession
	}
	found := false
	expired := false
	kept := rec.Device.Challenges[:0]
	for _, ch := range rec.Device.Challenges {
		if ch.Value != challenge {
			kept = append(kept, ch)
			continue
		}
		found = true
		if !now.Before(ch.ExpiresAt) {
			expired = true
		}
	}
	if !found {
		if err := commit(ctx, tx, &committed); err != nil {
			return err
		}
		return auth.ErrChallengeInvalid
	}
	rec.Device.Challenges = kept
	if err := updateChallengesTx(ctx, tx, hash, rec.Device.Challenges); err != nil {
		return err
	}
	if err := commit(ctx, tx, &committed); err != nil {
		return err
	}
	if expired {
		return auth.ErrChallengeInvalid
	}
	return nil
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
	tx, err := s.begin(ctx)
	if err != nil {
		return "", err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	rec, err := s.loadForUpdate(ctx, tx, hash)
	if err != nil {
		return "", err
	}
	now := s.clock.Now()
	if sessionTimedOut(rec, now, s.idle, s.absolute) {
		if err := deleteHashTx(ctx, tx, hash); err != nil {
			return "", err
		}
		if err := commit(ctx, tx, &committed); err != nil {
			return "", err
		}
		return "", auth.ErrNoSession
	}
	if len(rec.Device.PublicKey) > 0 {
		if err := commit(ctx, tx, &committed); err != nil {
			return "", err
		}
		return rec.Device.Identifier, auth.ErrDeviceKeyPresent
	}
	id := rand.Text()
	for id == plainSessionID || id == rec.PublicID {
		id = rand.Text()
	}
	tag, err := tx.Exec(ctx, `
		UPDATE sessions
		SET device_pubkey = $2, device_bound_at = $3, device_session_identifier = $4
		WHERE id_hash = $1 AND device_pubkey IS NULL
	`, hash[:], publicKey, now, id)
	if err != nil {
		return "", mapStoreErr(err)
	}
	if tag.RowsAffected() == 0 {
		if err := commit(ctx, tx, &committed); err != nil {
			return "", err
		}
		return rec.Device.Identifier, auth.ErrDeviceKeyPresent
	}
	if err := commit(ctx, tx, &committed); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Store) begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return tx, nil
}

func commit(ctx context.Context, tx pgx.Tx, committed *bool) error {
	if err := tx.Commit(ctx); err != nil {
		return mapStoreErr(err)
	}
	*committed = true
	return nil
}

func (s *Store) loadForUpdate(ctx context.Context, tx pgx.Tx, hash [32]byte) (*auth.Session, error) {
	rec, err := scanSession(tx.QueryRow(ctx, selectSessionSQL+` FOR UPDATE`, hash[:]))
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return rec, nil
}

func deleteHashTx(ctx context.Context, tx pgx.Tx, hash [32]byte) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, hash[:]); err != nil {
		return mapStoreErr(err)
	}
	return nil
}

func updateRotationTx(ctx context.Context, tx pgx.Tx, rec *auth.Session) error {
	var previousUntil any
	if !rec.Rotation.PreviousUntil.IsZero() {
		previousUntil = rec.Rotation.PreviousUntil
	}
	_, err := tx.Exec(ctx, `
		UPDATE sessions
		SET current_rid = $2,
		    current_rid_at = $3,
		    previous_rid = $4,
		    previous_rid_until = $5,
		    pending_rid = $6
		WHERE id_hash = $1
	`, rec.IDHash[:], rec.Rotation.CurrentID, rec.Rotation.CurrentAt,
		rec.Rotation.PreviousID, previousUntil, rec.Rotation.PendingID)
	if err != nil {
		return mapStoreErr(err)
	}
	return nil
}

func updateChallengesTx(ctx context.Context, tx pgx.Tx, hash [32]byte, challenges []auth.DeviceChallenge) error {
	raw, err := json.Marshal(toStoredChallenges(challenges))
	if err != nil {
		return errQueryFailed
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET challenges = $2 WHERE id_hash = $1`, hash[:], raw); err != nil {
		return mapStoreErr(err)
	}
	return nil
}

func mapStoreErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.ErrNoSession
	}
	return errQueryFailed
}

func pruneChallenges(in []auth.DeviceChallenge, now time.Time) []auth.DeviceChallenge {
	var live []auth.DeviceChallenge
	for _, ch := range in {
		if now.Before(ch.ExpiresAt) {
			live = append(live, ch)
		}
	}
	if len(live) > maxChallenges {
		live = append([]auth.DeviceChallenge(nil), live[len(live)-maxChallenges:]...)
	}
	return live
}

const selectSessionSQL = `
	SELECT id_hash, public_id, account_id, user_id,
	       created_at, last_seen_at, last_full_sign_in_at, user_agent,
	       current_rid, current_rid_at, previous_rid, previous_rid_until, pending_rid,
	       device_pubkey, device_bound_at, device_session_identifier, challenges
	FROM sessions
	WHERE id_hash = $1
`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSession(row rowScanner) (*auth.Session, error) {
	var (
		idHash        []byte
		previousUntil *time.Time
		pubkey        []byte
		boundAt       *time.Time
		challenges    []byte
		rec           auth.Session
	)
	err := row.Scan(
		&idHash, &rec.PublicID, &rec.AccountID, &rec.UserID,
		&rec.CreatedAt, &rec.LastSeenAt, &rec.LastFullSignIn, &rec.UserAgent,
		&rec.Rotation.CurrentID, &rec.Rotation.CurrentAt, &rec.Rotation.PreviousID, &previousUntil, &rec.Rotation.PendingID,
		&pubkey, &boundAt, &rec.Device.Identifier, &challenges,
	)
	if err != nil {
		return nil, err
	}
	if len(idHash) != sha256.Size {
		return nil, errQueryFailed
	}
	copy(rec.IDHash[:], idHash)
	if previousUntil != nil {
		rec.Rotation.PreviousUntil = *previousUntil
	}
	if len(pubkey) > 0 {
		rec.Device.PublicKey = append([]byte(nil), pubkey...)
	}
	if boundAt != nil {
		rec.Device.BoundAt = *boundAt
	}
	if len(challenges) > 0 {
		var stored []storedChallenge
		if err := json.Unmarshal(challenges, &stored); err != nil {
			return nil, errQueryFailed
		}
		rec.Device.Challenges = fromStoredChallenges(stored)
	}
	return &rec, nil
}

type storedChallenge struct {
	Value     string    `json:"value"`
	ExpiresAt time.Time `json:"expires_at"`
}

func fromStoredChallenges(in []storedChallenge) []auth.DeviceChallenge {
	if len(in) == 0 {
		return nil
	}
	out := make([]auth.DeviceChallenge, len(in))
	for i, ch := range in {
		out[i] = auth.DeviceChallenge{Value: ch.Value, ExpiresAt: ch.ExpiresAt}
	}
	return out
}

func toStoredChallenges(in []auth.DeviceChallenge) []storedChallenge {
	out := make([]storedChallenge, len(in))
	for i, ch := range in {
		out[i] = storedChallenge{Value: ch.Value, ExpiresAt: ch.ExpiresAt}
	}
	return out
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

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
