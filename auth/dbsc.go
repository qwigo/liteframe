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

import "strconv"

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
)

func formatRegistrationHeader(challenge string) string {
	return `(ES256);path="` + DBSCRegisterPath + `";challenge=` + strconv.Quote(challenge)
}
