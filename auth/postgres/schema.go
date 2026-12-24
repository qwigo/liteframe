// Package postgres implements auth.Store on Postgres using pgxpool.
// Connection settings come from the DSN passed to Open; there is no default.
// Hosts apply schema.sql (or call Store.ApplySchema). Row Level Security is
// a host duty and is not enabled here.
package postgres

import _ "embed"

//go:embed schema.sql
var schemaSQL string
