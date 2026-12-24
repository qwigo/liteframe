// Device Bound Session Credentials (DBSC) — spec v4 §16.
//
// Draft: https://w3c.github.io/webappsec-dbsc/ (Editor’s Draft, 14 December 2026),
// read 2026-12-23. v4 §16 matches draft ED 2026-12-14 for the fields we
// implement: Secure-Session-Registration (inner-list algorithms + path and
// challenge parameters), Secure-Session-Response (sf-string JWT proof),
// Secure-Session-Challenge ("challenge";id="session_identifier"),
// Sec-Secure-Session-Id, JSON session instructions (session_identifier,
// refresh_url, scope.include_site, scope_specification, credentials cookie
// name/attributes), and proof JWT typ dbsc+jwt with jwk on registration only.
//
// Deltas we do not follow because they would add surface or weaken v4:
// the draft also lists ES384, RS256, and none; we accept ES256 only.
// Federated provider_key / provider_session_id / provider_url key sharing
// is not implemented. continue:false session teardown and
// allowed_refresh_initiators are omitted (draft defaults apply).
// Secure-Session-Skipped is a user-agent debug list in the draft; v4
// forbids using it for access control, and we ignore it for access.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"
)

const (
	// DBSCRegisterPath is the registration endpoint offered at login.
	DBSCRegisterPath = "/auth/dbsc/register"
	// DBSCRefreshPath is the refresh endpoint returned in registration JSON.
	DBSCRefreshPath = "/auth/dbsc/refresh"

	headerSecureSessionRegistration = "Secure-Session-Registration"
	headerSecureSessionResponse     = "Secure-Session-Response"
	headerSecureSessionChallenge    = "Secure-Session-Challenge"
	headerSecSecureSessionID        = "Sec-Secure-Session-Id"
	headerSecureSessionSkipped      = "Secure-Session-Skipped"

	boundCookieAttributes = "Path=/; Secure; HttpOnly; SameSite=Strict"
)

var errBoundCookieRequired = errors.New("auth: bound cookie required")

func formatRegistrationHeader(challenge string) string {
	return `(ES256);path="` + DBSCRegisterPath + `";challenge=` + strconv.Quote(challenge)
}

func formatChallengeHeader(challenge, identifier string) string {
	return strconv.Quote(challenge) + `;id=` + strconv.Quote(identifier)
}

type dbscSessionInstructions struct {
	SessionIdentifier string           `json:"session_identifier"`
	RefreshURL        string           `json:"refresh_url"`
	Scope             dbscScope        `json:"scope"`
	Credentials       []dbscCredential `json:"credentials"`
}

type dbscScope struct {
	IncludeSite        bool            `json:"include_site"`
	ScopeSpecification []dbscScopeRule `json:"scope_specification"`
}

type dbscScopeRule struct {
	Type string `json:"type"`
	Path string `json:"path"`
}

type dbscCredential struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Attributes string `json:"attributes"`
}

func dbscRegistrationBody(identifier string) dbscSessionInstructions {
	return dbscSessionInstructions{
		SessionIdentifier: identifier,
		RefreshURL:        DBSCRefreshPath,
		Scope: dbscScope{
			IncludeSite: false,
			ScopeSpecification: []dbscScopeRule{
				{Type: "exclude", Path: "/static"},
			},
		},
		Credentials: []dbscCredential{
			{
				Type:       "cookie",
				Name:       BoundCookieName,
				Attributes: boundCookieAttributes,
			},
		},
	}
}

// DBSCRegisterHandler returns a POST-only handler for Secure-Session-Registration.
// It binds a device public key to the current session once. Rotation IDs are
// accepted without issuing a pending rid.
func (a *Authenticator) DBSCRegisterHandler() http.Handler {
	return http.HandlerFunc(a.serveDBSCRegister)
}

func (a *Authenticator) serveDBSCRegister(w http.ResponseWriter, r *http.Request) {
	setDBSCHeaders(w)
	if a == nil || a.Tokens == nil || a.Store == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	claims, sess, err := a.authenticateDBSC(r)
	if err != nil {
		if errors.Is(err, ErrNoSession) || errors.Is(err, ErrInvalidToken) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if len(sess.Device.PublicKey) > 0 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	pub, jti, err := parseDBSCProof(r.Header.Get(headerSecureSessionResponse), dbscProofRegister, nil)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err := a.Store.ConsumeChallenge(r.Context(), claims.SessionID, jti); err != nil {
		if errors.Is(err, ErrNoSession) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if errors.Is(err, errChallengeInvalid) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	identifier, err := a.Store.BindDevice(r.Context(), claims.SessionID, pub)
	if err != nil {
		if errors.Is(err, errDeviceKeyPresent) || errors.Is(err, ErrNoSession) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if err := a.writeBoundCookie(w, claims); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if err := a.writeNewChallenge(r.Context(), w, claims.SessionID, identifier); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(dbscRegistrationBody(identifier))
}

// DBSCRefreshHandler returns a POST-only handler that issues a new bound
// cookie when the proof matches the stored device key. Missing or invalid
// proofs are 403 with a fresh challenge. Rotation IDs are not changed.
func (a *Authenticator) DBSCRefreshHandler() http.Handler {
	return http.HandlerFunc(a.serveDBSCRefresh)
}

func (a *Authenticator) serveDBSCRefresh(w http.ResponseWriter, r *http.Request) {
	setDBSCHeaders(w)
	if a == nil || a.Tokens == nil || a.Store == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	claims, sess, err := a.authenticateDBSC(r)
	if err != nil {
		if errors.Is(err, ErrNoSession) || errors.Is(err, ErrInvalidToken) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if len(sess.Device.PublicKey) == 0 || sess.Device.Identifier == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	gotID, err := parseSFString(r.Header.Get(headerSecSecureSessionID))
	if err != nil || gotID != sess.Device.Identifier {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	rawProof := r.Header.Get(headerSecureSessionResponse)
	_, jti, err := parseDBSCProof(rawProof, dbscProofRefresh, sess.Device.PublicKey)
	if err != nil {
		a.writeRefreshChallenge(w, r, claims.SessionID, sess.Device.Identifier)
		return
	}
	if err := a.Store.ConsumeChallenge(r.Context(), claims.SessionID, jti); err != nil {
		if errors.Is(err, errChallengeInvalid) {
			a.writeRefreshChallenge(w, r, claims.SessionID, sess.Device.Identifier)
			return
		}
		if errors.Is(err, ErrNoSession) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if err := a.writeBoundCookie(w, claims); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if err := a.writeNewChallenge(r.Context(), w, claims.SessionID, sess.Device.Identifier); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *Authenticator) writeRefreshChallenge(w http.ResponseWriter, r *http.Request, sessionID, identifier string) {
	if err := a.writeNewChallenge(r.Context(), w, sessionID, identifier); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusForbidden)
}

func (a *Authenticator) authenticateDBSC(r *http.Request) (*Claims, *Session, error) {
	claims, sess, _, err := a.lookupSession(r)
	if err != nil {
		return nil, nil, err
	}
	now := a.Tokens.clock.Now()
	if !rotationIDAccepted(sess, claims.RotationID, now) {
		return nil, nil, ErrNoSession
	}
	return claims, sess, nil
}

func rotationIDAccepted(sess *Session, rid string, now time.Time) bool {
	if sess == nil {
		return false
	}
	if rid == sess.Rotation.CurrentID {
		return true
	}
	if sess.Rotation.PendingID != "" && rid == sess.Rotation.PendingID {
		return true
	}
	if sess.Rotation.PreviousID != "" && rid == sess.Rotation.PreviousID && !now.After(sess.Rotation.PreviousUntil) {
		return true
	}
	return false
}

func (a *Authenticator) writeBoundCookie(w http.ResponseWriter, claims *Claims) error {
	token, err := a.Tokens.Sign(TokenTypeSessionBound, Claims{
		AccountID:  claims.AccountID,
		UserID:     claims.UserID,
		SessionID:  claims.SessionID,
		RotationID: claims.RotationID,
	})
	if err != nil {
		return err
	}
	SetBoundCookie(w, token)
	return nil
}

func (a *Authenticator) writeNewChallenge(ctx context.Context, w http.ResponseWriter, sessionID, identifier string) error {
	ch, err := a.Store.AddChallenge(ctx, sessionID)
	if err != nil {
		return err
	}
	w.Header().Set(headerSecureSessionChallenge, formatChallengeHeader(ch, identifier))
	return nil
}

func setDBSCHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", cacheNoStore)
}
