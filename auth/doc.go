// Package auth implements JWT cookie sessions for liteframe.
//
// MemoryStore is for tests and single-process development only. It is not
// atomic across processes; Postgres and Redis backends implement Store for
// production.
package auth
