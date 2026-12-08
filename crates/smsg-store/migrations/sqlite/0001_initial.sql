-- Baseline v0.5.3 SQLite schema (idempotent for seamless upgrade of existing databases).

CREATE TABLE IF NOT EXISTS groups (
    gid TEXT PRIMARY KEY NOT NULL,
    enabled INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    uid TEXT PRIMARY KEY NOT NULL,
    gid TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    FOREIGN KEY (gid) REFERENCES groups(gid) ON DELETE CASCADE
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
    route_order INTEGER PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mo_routes (
    route_order INTEGER PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mt_interceptors (
    interceptor_order INTEGER PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mo_interceptors (
    interceptor_order INTEGER PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_quotas (
    uid TEXT PRIMARY KEY NOT NULL,
    balance_micros INTEGER,
    sms_count INTEGER,
    early_percent INTEGER,
    http_throughput REAL,
    smpps_throughput REAL,
    wal_seq INTEGER NOT NULL DEFAULT 0,
    lease_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settled_bills (
    parent_msg_id TEXT NOT NULL,
    part_no INTEGER NOT NULL,
    settled_at INTEGER NOT NULL,
    PRIMARY KEY (parent_msg_id, part_no)
);
CREATE INDEX IF NOT EXISTS idx_settled_bills_settled_at ON settled_bills(settled_at);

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
    unit_rate_micros INTEGER NOT NULL DEFAULT 0,
    total_charge_micros INTEGER NOT NULL DEFAULT 0,
    short_message TEXT,
    status TEXT NOT NULL,
    status_code TEXT,
    dlr_err TEXT,
    trials INTEGER NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_submit_log_created_at ON submit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submit_log_uid_created ON submit_log(uid, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submit_log_gid_created ON submit_log(gid, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submit_log_cid_created ON submit_log(routed_cid, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submit_log_status ON submit_log(status);
CREATE INDEX IF NOT EXISTS idx_submit_log_client_ref ON submit_log(client_ref);
CREATE INDEX IF NOT EXISTS idx_submit_log_dest ON submit_log(destination_addr);
CREATE INDEX IF NOT EXISTS idx_submit_log_server_msgid ON submit_log(server_msgid);
