-- Session table for auth.Store. Hosts apply this file; the library does
-- not auto-migrate on Open. Session IDs are stored only as SHA-256
-- hashes in id_hash; there is no plaintext identifier column.
--
-- Row Level Security is a host duty. Enabling RLS with
-- current_setting('app.account_id', true) would break the library's own
-- access unless the host SETs that GUC on every connection. This schema
-- therefore does not ENABLE ROW LEVEL SECURITY.

CREATE TABLE IF NOT EXISTS sessions (
    id_hash bytea PRIMARY KEY,
    public_id text UNIQUE NOT NULL,
    account_id text NOT NULL,
    user_id text NOT NULL,
    created_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    last_full_sign_in_at timestamptz NOT NULL,
    user_agent text NOT NULL DEFAULT '',
    current_rid text NOT NULL,
    current_rid_at timestamptz NOT NULL,
    previous_rid text NOT NULL DEFAULT '',
    previous_rid_until timestamptz,
    pending_rid text NOT NULL DEFAULT '',
    device_pubkey bytea,
    device_bound_at timestamptz,
    device_session_identifier text NOT NULL DEFAULT '',
    challenges jsonb NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX IF NOT EXISTS sessions_account_user_idx
    ON sessions (account_id, user_id);
