// Package auth implements JWT cookie sessions for liteframe.
//
// Session tokens are stored in the __Host-session cookie. Protect wraps the
// whole application with http.NewCrossOriginProtection and optional HSTS.
// Protect applies SecurityHeaders outside CrossOriginProtection so the
// spec CSP and related headers are present on every response, including
// login, logout, and COP 403 rejections. RequireLogin
// validates the cookie JWT, checks the session record, compares the
// rotation ID, and stores claims on the request context. LoginHandler,
// LogoutHandler, and ReauthHandler create and revoke sessions; they do
// not render HTML. Hosts wrap sensitive routes with RequireRecentAuth.
// OAuth start and callback handlers sign in with Google or Microsoft
// using (iss, sub) only.
//
// Account and user IDs come from validated claims only. Tenant lookups
// take AccountScope from ScopeFromContext or ScopeFromClaims; hosts
// must include that account id in the query itself. Another tenant's
// record is not-found (HTTP 404), never 403.
//
// Hosts include HTMXConfigMeta in the base layout as a static snippet.
// Use html/template for all user-visible text. Never pass user content
// through template.HTML, template.JS, template.URL, or template.HTMLAttr.
// Move inline scripts into files; put .htmx-indicator in the host
// stylesheet; use Alpine's CSP build with Alpine.data in a file. Do not
// add script nonces. Real-Chrome tests (injected script, hx-on, Back
// after logout) remain a host duty; this package does not add chromedp.
//
// MemoryStore is for tests and single-process development only. It is not
// atomic across processes; Postgres and Redis backends implement Store for
// production. MemoryLimiter is likewise in-process only; failed-attempt
// counters must be shared across processes in production (a Redis limiter
// is a documented gap).
//
// Remaining attacker capabilities: malware on the user's device can act
// through the browser while signed in. Malware present at sign-in may
// defeat device binding. Browsers without DBSC keep rotation, timeout,
// and revoke only: a stolen cookie works until rotation, timeout, or
// revoke. This package does not claim to be secure.
package auth
