package postgres

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSchemaSQLHasNoSecrets(t *testing.T) {
	data, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	raw := strings.ToLower(src)
	for _, needle := range []string{"password", "postgres://", "@localhost"} {
		if strings.Contains(raw, needle) {
			t.Fatalf("schema.sql must not contain %q", needle)
		}
	}
	if regexp.MustCompile(`(?i)(^|[^a-z0-9_])session_id([^a-z0-9_]|$)`).MatchString(src) {
		t.Fatal("schema.sql must not name a session_id column")
	}
}

func TestSchemaHasRequiredColumns(t *testing.T) {
	ctx := context.Background()
	conn := connectTest(t)
	t.Cleanup(func() { conn.Close(ctx) })

	schema := uniqueSchema(t)
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatalf("CREATE SCHEMA: %v", err)
	}
	if _, err := conn.Exec(ctx, "SET search_path TO "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatalf("SET search_path: %v", err)
	}
	sqlBytes, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("apply schema.sql: %v", err)
	}

	var dataType string
	err = conn.QueryRow(ctx, `
		SELECT data_type
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'sessions'
		  AND column_name = 'id_hash'
	`).Scan(&dataType)
	if err != nil {
		t.Fatalf("information_schema id_hash: %v", err)
	}
	if dataType != "bytea" {
		t.Fatalf("id_hash type = %q, want bytea", dataType)
	}

	var sessionIDCols int
	err = conn.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'sessions'
		  AND column_name = 'session_id'
	`).Scan(&sessionIDCols)
	if err != nil {
		t.Fatalf("information_schema session_id: %v", err)
	}
	if sessionIDCols != 0 {
		t.Fatal("sessions must not have a session_id column")
	}

	required := []string{
		"id_hash", "public_id", "account_id", "user_id",
		"created_at", "last_seen_at", "last_full_sign_in_at",
		"current_rid", "current_rid_at", "previous_rid", "previous_rid_until", "pending_rid",
		"device_pubkey", "device_bound_at", "device_session_identifier", "challenges",
	}
	for _, col := range required {
		var n int
		err := conn.QueryRow(ctx, `
			SELECT COUNT(*)
			FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = 'sessions'
			  AND column_name = $1
		`, col).Scan(&n)
		if err != nil {
			t.Fatalf("information_schema %s: %v", col, err)
		}
		if n != 1 {
			t.Fatalf("sessions.%s missing", col)
		}
	}
}

func dsnOrSkip(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("LITEFRAME_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("LITEFRAME_POSTGRES_DSN is unset; skipping Postgres tests")
	}
	return dsn
}

func connectTest(t *testing.T) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsnOrSkip(t))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return conn
}

func uniqueSchema(t *testing.T) string {
	t.Helper()
	name := "lf_" + strings.ToLower(t.Name())
	name = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r
		case r >= '0' && r <= '9':
			return r
		case r == '_':
			return r
		default:
			return '_'
		}
	}, name)
	if len(name) > 63 {
		name = name[:63]
	}
	return name
}
