// Package auth implements JWT cookie sessions for liteframe.
//
// Session tokens are stored in the __Host-session cookie. Protect wraps the
// whole application with http.NewCrossOriginProtection and optional HSTS.
//
// MemoryStore is for tests and single-process development only. It is not
// atomic across processes; Postgres and Redis backends implement Store for
// production.
package auth
