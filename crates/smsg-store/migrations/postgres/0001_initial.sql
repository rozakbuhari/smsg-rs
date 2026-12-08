-- Baseline v0.5.3 PostgreSQL schema (idempotent for seamless upgrade of existing databases).

CREATE TABLE IF NOT EXISTS groups (
    gid TEXT PRIMARY KEY NOT NULL,
    enabled BOOLEAN NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    uid TEXT PRIMARY KEY NOT NULL,
    gid TEXT NOT NULL REFERENCES groups(gid) ON DELETE CASCADE,
    username TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_gid ON users(gid);

CREATE TABLE IF NOT EXISTS smpp_connectors (
    cid TEXT PRIMARY KEY NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS http_connectors (
    cid TEXT PRIMARY KEY NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS filters (
    fid TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mt_routes (
    route_order BIGINT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mo_routes (
    route_order BIGINT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mt_interceptors (
    interceptor_order BIGINT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mo_interceptors (
    interceptor_order BIGINT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cluster_meta (
    key TEXT PRIMARY KEY NOT NULL,
    version BIGINT NOT NULL DEFAULT 1
);
INSERT INTO cluster_meta (key, version) VALUES ('config', 1) ON CONFLICT (key) DO NOTHING;

CREATE TABLE IF NOT EXISTS user_quotas (
    uid TEXT PRIMARY KEY NOT NULL,
    balance_micros BIGINT,
    sms_count BIGINT,
    early_percent SMALLINT,
    http_throughput DOUBLE PRECISION,
    smpps_throughput DOUBLE PRECISION,
    escrowed_balance BIGINT NOT NULL DEFAULT 0
);
ALTER TABLE user_quotas ADD COLUMN IF NOT EXISTS escrowed_balance BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS credit_leases (
    lease_id UUID PRIMARY KEY NOT NULL,
    node_id TEXT NOT NULL,
    uid TEXT NOT NULL,
    granted_balance BIGINT NOT NULL,
    spent_balance BIGINT NOT NULL DEFAULT 0,
    granted_sms BIGINT NOT NULL,
    spent_sms BIGINT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_credit_leases_node_uid ON credit_leases(node_id, uid);
CREATE INDEX IF NOT EXISTS idx_credit_leases_expires_at ON credit_leases(expires_at);

CREATE TABLE IF NOT EXISTS settled_bills (
    parent_msg_id UUID NOT NULL,
    part_no SMALLINT NOT NULL,
    uid TEXT NOT NULL,
    amount_micros BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (parent_msg_id, part_no)
);
CREATE INDEX IF NOT EXISTS idx_settled_bills_created_at ON settled_bills (created_at);

CREATE TABLE IF NOT EXISTS submit_log (
    msg_id TEXT PRIMARY KEY NOT NULL,
    server_msgid TEXT,
    client_ref TEXT,
    uid TEXT,
    gid TEXT,
    source_connector TEXT NOT NULL,
    routed_cid TEXT,
    source_addr TEXT NOT NULL,
    destination_addr TEXT NOT NULL,
    parts INTEGER NOT NULL DEFAULT 1,
    unit_rate_micros BIGINT NOT NULL DEFAULT 0,
    total_charge_micros BIGINT NOT NULL DEFAULT 0,
    short_message TEXT,
    status TEXT NOT NULL,
    status_code TEXT,
    dlr_err TEXT,
    trials INTEGER NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_submit_log_created_at ON submit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submit_log_uid_created ON submit_log(uid, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submit_log_gid_created ON submit_log(gid, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submit_log_cid_created ON submit_log(routed_cid, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submit_log_status ON submit_log(status);
CREATE INDEX IF NOT EXISTS idx_submit_log_client_ref ON submit_log(client_ref);
CREATE INDEX IF NOT EXISTS idx_submit_log_dest ON submit_log(destination_addr);
CREATE INDEX IF NOT EXISTS idx_submit_log_server_msgid ON submit_log(server_msgid);
