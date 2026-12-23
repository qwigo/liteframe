// Package auth implements JWT cookie sessions for liteframe.
//
// Session tokens are stored in the __Host-session cookie. Protect wraps the
// whole application with http.NewCrossOriginProtection and optional HSTS.
// RequireLogin validates the cookie JWT, checks the session record,
// compares the rotation ID, and stores claims on the request context.
// LoginHandler, LogoutHandler, and ReauthHandler create and revoke
// sessions; they do not render HTML. Hosts wrap sensitive routes with
// RequireRecentAuth. OAuth start and callback handlers sign in with
// Google or Microsoft using (iss, sub) only.
//
// MemoryStore is for tests and single-process development only. It is not
// atomic across processes; Postgres and Redis backends implement Store for
// production. MemoryLimiter is likewise in-process only; failed-attempt
// counters must be shared across processes in production (a Redis limiter
// is a documented gap).
//
// Remaining attacker capabilities: malware on the user's device can act
// through the browser while signed in. Without device binding (not yet
// enabled), a stolen cookie works until rotation detects reuse, it times
// out, or it is revoked. This package does not claim to be secure.
package auth
