-- v0.6.0 PostgreSQL foundations: multi-tenancy/margin hooks, normalized CDR status, revocable API keys.

ALTER TABLE groups ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE users ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE submit_log ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE submit_log ADD COLUMN IF NOT EXISTS buy_rate_micros BIGINT;
ALTER TABLE submit_log ADD COLUMN IF NOT EXISTS margin_micros BIGINT;

UPDATE submit_log SET status = UPPER(status) WHERE status != UPPER(status);

CREATE TABLE IF NOT EXISTS api_keys (
    key_id TEXT PRIMARY KEY NOT NULL,
    key_prefix TEXT NOT NULL UNIQUE,
    key_hash TEXT NOT NULL,
    uid TEXT NOT NULL,
    name TEXT NOT NULL,
    scopes_json TEXT NOT NULL DEFAULT '[]',
    created_at BIGINT NOT NULL,
    expires_at BIGINT,
    revoked_at BIGINT,
    last_used_at BIGINT
);
CREATE INDEX IF NOT EXISTS idx_api_keys_uid ON api_keys(uid);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(key_prefix);
