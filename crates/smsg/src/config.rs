use anyhow::{Context, Result, bail};
use compact_str::CompactString;
use fjall::PersistMode;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use smsg_core::{
    BindMode, Cid, DlrMsgIdBase, Fid, Gid, Group, HttpConnector, HttpMethod, MoConnectorRef, Money,
    PasswordHash, SmppClientConfig, Uid, User, deserialize_opt_smpp_interface_version,
    validate_username,
};
use smsg_engine::{CdrConfig, EngineConfig, GatewayEngine};
use smsg_grpc::{
    DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION, DEFAULT_MAX_DECODING_MESSAGE_SIZE,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_STREAM_MAX_IN_FLIGHT, GrpcServerConfig, GrpcTlsConfig,
    MAX_GRPC_BATCH_SIZE, ReloadableGrpcTls,
};
use smsg_http::{
    DEFAULT_ADMIN_AUTH_MAX_FAILURES_PER_MIN, DEFAULT_HTTP_MAX_BODY_BYTES,
    DEFAULT_HTTP_REQUEST_TIMEOUT, DEFAULT_MAX_BATCH_RECIPIENTS, DEFAULT_MAX_CONCURRENT_BATCHES,
    DEFAULT_MAX_SCHEDULE_HORIZON, DEFAULT_MAX_V2_BATCH_ITEMS, HttpServerOptions, HttpTlsConfig,
    TrustedProxies,
};
use smsg_router::{
    FilterDef, MoRoute, MoRouteKind, MtRoute, MtRouteKind, RouterError, WeightedTarget,
};
use smsg_smpp::SmppServerConfig;
use smsg_sms::{DlrPduMode, SplitMethod};
use smsg_store::{
    ClusterStoreConfig, ConfigStore, DlrConfig, FilterRecord, MoRouteRecord, MtRouteRecord,
    NatsClientConfig, StandaloneStoreConfig, WalConfig,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::info;

/// Frozen `smsg.toml` schema version supported by this release.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Known insecure placeholder Admin Bearer tokens that must be rejected in production mode.
pub const KNOWN_PLACEHOLDER_ADMIN_TOKENS: &[&str] = &[
    "change-me-to-a-strong-random-token",
    "REPLACE_VIA_SMSG_ADMIN_TOKEN_ENV",
];

/// Redacts any embedded userinfo (`scheme://user:pass@host` or `user:pass@host`) from a NATS URL
/// so credentials are never written to logs.
pub fn redact_nats_url(raw: &str) -> String {
    let (prefix, rest) = match raw.find("://") {
        Some(idx) => (&raw[..idx + 3], &raw[idx + 3..]),
        None => ("", raw),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some(at_pos) = authority.rfind('@') {
        format!("{prefix}***@{}", &rest[at_pos + 1..])
    } else {
        raw.to_owned()
    }
}

fn redact_single_url_token(token: &str) -> String {
    if token.contains("://") {
        let authority_redacted = redact_nats_url(token);
        if let Some(q_idx) = authority_redacted.find('?') {
            let (before_q, after_q) = authority_redacted.split_at(q_idx + 1);
            let (query, frag) = match after_q.find('#') {
                Some(f_idx) => (&after_q[..f_idx], &after_q[f_idx..]),
                None => (after_q, ""),
            };
            let redacted_query: String = query
                .split('&')
                .map(|pair| match pair.split_once('=') {
                    Some((k, _)) if k.eq_ignore_ascii_case("password") => format!("{k}=***"),
                    _ => pair.to_owned(),
                })
                .collect::<Vec<_>>()
                .join("&");
            return format!("{before_q}{redacted_query}{frag}");
        }
        return authority_redacted;
    }
    token.to_owned()
}

/// Redacts embedded credentials from one or more database URLs or libpq keyword-value connection
/// strings (`postgres://user:pass@host/db?password=...` or `host=... password=...`) so passwords
/// are never printed to stdout, stderr, or logs.
pub fn redact_db_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        // Redact every URL token and any libpq `password=...` tokens even inside multi-URL
        // error strings.
        let mut out = String::with_capacity(trimmed.len());
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_whitespace() {
                out.push(bytes[i] as char);
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let tok = &trimmed[start..i];
            if tok.contains("://") {
                out.push_str(&redact_single_url_token(tok));
            } else if let Some((k, _)) = tok.split_once('=')
                && k.eq_ignore_ascii_case("password")
            {
                out.push_str(k);
                out.push_str("=***");
            } else {
                out.push_str(tok);
            }
        }
        return out;
    }

    if trimmed.contains('@') && !trimmed.contains(' ') {
        return redact_nats_url(trimmed);
    }

    // libpq keyword=value format (e.g. "host=pg user=smsg password='my secret' dbname=smsg")
    let mut out = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            out.push(bytes[i] as char);
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &trimmed[key_start..i];
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1; // skip '='
            let val_start = i;
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            } else {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
            if key.eq_ignore_ascii_case("password") {
                out.push_str(key);
                out.push_str("=***");
            } else {
                out.push_str(&trimmed[key_start..i]);
            }
            let _ = val_start;
        } else {
            out.push_str(key);
        }
    }
    out
}

/// Inspects raw TOML input for deprecated TLS key names (`cert_path` / `key_path`) under
/// `[smpp_server]`, `[http]`, `[admin]`, and `[grpc]`, returning human-readable deprecation
/// warnings recommending canonical `tls_cert_path` / `tls_key_path`.
pub fn detect_deprecated_tls_keys(raw_toml: &str) -> Vec<String> {
    let Ok(val) = raw_toml.parse::<toml::Value>() else {
        return Vec::new();
    };
    let Some(root) = val.as_table() else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    for section in ["smpp_server", "http", "admin", "grpc"] {
        if let Some(table) = root.get(section).and_then(toml::Value::as_table) {
            if table.contains_key("cert_path") {
                warnings.push(format!(
                    "[{section}].cert_path is deprecated; rename to [{section}].tls_cert_path"
                ));
            }
            if table.contains_key("key_path") {
                warnings.push(format!(
                    "[{section}].key_path is deprecated; rename to [{section}].tls_key_path"
                ));
            }
        }
    }
    warnings
}

fn resolve_tls_pair(
    section: &str,
    cert_path: Option<&PathBuf>,
    key_path: Option<&PathBuf>,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let cert = cert_path.filter(|p| !p.as_os_str().is_empty());
    let key = key_path.filter(|p| !p.as_os_str().is_empty());
    match (cert, key) {
        (Some(c), Some(k)) => Ok(Some((c.clone(), k.clone()))),
        (Some(_), None) | (None, Some(_)) => {
            bail!("{section} TLS requires both tls_cert_path and tls_key_path")
        }
        (None, None) => Ok(None),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// Frozen `smsg.toml` schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub storage: StorageTomlConfig,
    #[serde(default)]
    pub wal: WalTomlConfig,
    #[serde(default)]
    pub dlr: DlrTomlConfig,
    #[serde(default)]
    pub engine: EngineTomlConfig,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub smpp_server: SmppServerSection,
    #[serde(default)]
    pub grpc: GrpcConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub cluster: Option<ClusterTomlConfig>,
    #[serde(default)]
    pub security: SecurityConfig,
    /// Optional top-level list of trusted reverse-proxy CIDRs/IPs (merged with `[security].trusted_proxies`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub compat: CompatConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub cdr: CdrTomlConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub bootstrap: BootstrapConfig,
    /// Non-fatal deprecation warnings detected while parsing the raw TOML file.
    #[serde(skip)]
    pub deprecation_warnings: Vec<String>,
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

fn default_mode() -> String {
    "standalone".to_owned()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/smsg")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageTomlConfig {
    /// Maximum number of concurrent SQLite connections in standalone mode (default `8`).
    #[serde(default = "default_sqlite_max_connections")]
    pub sqlite_max_connections: u32,
}

fn default_sqlite_max_connections() -> u32 {
    StandaloneStoreConfig::default().sqlite_max_connections
}

impl Default for StorageTomlConfig {
    fn default() -> Self {
        Self {
            sqlite_max_connections: default_sqlite_max_connections(),
        }
    }
}

impl StorageTomlConfig {
    pub fn to_standalone_store_config(&self) -> StandaloneStoreConfig {
        StandaloneStoreConfig {
            sqlite_max_connections: self.sqlite_max_connections,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalTomlConfig {
    /// Hard memory cap for fjall's WAL block cache in bytes (default: 256 MiB).
    #[serde(default = "default_wal_cache_size_bytes")]
    pub cache_size_bytes: u64,
    /// Rotate to a new `wal_seg_<n>` keyspace after this many bytes (default: 64 MiB).
    #[serde(default = "default_wal_segment_max_bytes")]
    pub segment_max_bytes: u64,
    /// Rotate to a new `wal_seg_<n>` keyspace after this many WAL entries (default: 50,000).
    #[serde(default = "default_wal_segment_max_entries")]
    pub segment_max_entries: usize,
    /// Maximum commands drained into a single group-commit batch (default: 4,096).
    #[serde(default = "default_wal_group_commit_max_msgs")]
    pub group_commit_max_msgs: usize,
    /// Bounded MPSC channel capacity feeding the group-commit flusher (default: 16,384).
    #[serde(default = "default_wal_channel_capacity")]
    pub channel_capacity: usize,
    /// Maximum total parts held in ready queues before returning QueueFull (default: 1,000,000; `0` disables).
    #[serde(default = "default_wal_max_queue_depth")]
    pub max_queue_depth: usize,
    /// Durability mode for WAL flushes: `"sync_data"` (default), `"sync_all"`, or `"buffered"`.
    #[serde(default = "default_wal_sync_mode")]
    pub sync_mode: String,
}

fn default_wal_cache_size_bytes() -> u64 {
    WalConfig::default().cache_size_bytes
}
fn default_wal_segment_max_bytes() -> u64 {
    WalConfig::default().segment_max_bytes
}
fn default_wal_segment_max_entries() -> usize {
    WalConfig::default().segment_max_entries
}
fn default_wal_group_commit_max_msgs() -> usize {
    WalConfig::default().group_commit_max_msgs
}
fn default_wal_channel_capacity() -> usize {
    WalConfig::default().channel_capacity
}
fn default_wal_max_queue_depth() -> usize {
    WalConfig::default().max_queue_depth
}
fn default_wal_sync_mode() -> String {
    "sync_data".to_owned()
}

impl Default for WalTomlConfig {
    fn default() -> Self {
        Self {
            cache_size_bytes: default_wal_cache_size_bytes(),
            segment_max_bytes: default_wal_segment_max_bytes(),
            segment_max_entries: default_wal_segment_max_entries(),
            group_commit_max_msgs: default_wal_group_commit_max_msgs(),
            channel_capacity: default_wal_channel_capacity(),
            max_queue_depth: default_wal_max_queue_depth(),
            sync_mode: default_wal_sync_mode(),
        }
    }
}

impl WalTomlConfig {
    pub fn parse_sync_mode(&self) -> Result<PersistMode> {
        match self.sync_mode.trim().to_ascii_lowercase().as_str() {
            "sync_data" => Ok(PersistMode::SyncData),
            "sync_all" => Ok(PersistMode::SyncAll),
            "buffered" | "buffer" => Ok(PersistMode::Buffer),
            other => bail!(
                "invalid [wal].sync_mode '{other}': expected 'sync_data', 'sync_all', or 'buffered'"
            ),
        }
    }

    pub fn to_wal_config(&self) -> Result<WalConfig> {
        Ok(WalConfig {
            cache_size_bytes: self.cache_size_bytes,
            segment_max_bytes: self.segment_max_bytes,
            segment_max_entries: self.segment_max_entries,
            group_commit_max_msgs: self.group_commit_max_msgs,
            channel_capacity: self.channel_capacity,
            sync_mode: self.parse_sync_mode()?,
            max_queue_depth: self.max_queue_depth,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlrTomlConfig {
    /// Hard memory cap for fjall's DLR block cache in bytes (default: 128 MiB).
    #[serde(default = "default_dlr_cache_size_bytes")]
    pub cache_size_bytes: u64,
    /// Hot `moka` cache entry capacity for DLR correlation (default: 1,500,000).
    #[serde(default = "default_dlr_moka_max_capacity")]
    pub moka_max_capacity: u64,
    /// Pending-message origin cache capacity (default: 500,000).
    #[serde(default = "default_dlr_pending_msg_capacity")]
    pub pending_msg_capacity: u64,
    /// Number of hours to retain hourly `dlr_<epoch_hour>` keyspaces (default: 72).
    #[serde(default = "default_dlr_retention_hours")]
    pub retention_hours: u64,
}

fn default_dlr_cache_size_bytes() -> u64 {
    DlrConfig::default().cache_size_bytes
}
fn default_dlr_moka_max_capacity() -> u64 {
    DlrConfig::default().moka_max_capacity
}
fn default_dlr_pending_msg_capacity() -> u64 {
    DlrConfig::default().pending_msg_capacity
}
fn default_dlr_retention_hours() -> u64 {
    DlrConfig::default().retention_hours
}

impl Default for DlrTomlConfig {
    fn default() -> Self {
        Self {
            cache_size_bytes: default_dlr_cache_size_bytes(),
            moka_max_capacity: default_dlr_moka_max_capacity(),
            pending_msg_capacity: default_dlr_pending_msg_capacity(),
            retention_hours: default_dlr_retention_hours(),
        }
    }
}

impl DlrTomlConfig {
    pub fn to_dlr_config(&self) -> DlrConfig {
        DlrConfig {
            cache_size_bytes: self.cache_size_bytes,
            moka_max_capacity: self.moka_max_capacity,
            pending_msg_capacity: self.pending_msg_capacity,
            retention_hours: self.retention_hours,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineTomlConfig {
    /// HTTP DLR webhook request timeout in seconds (default: 30).
    #[serde(default = "default_30")]
    pub dlr_http_timeout_secs: u64,
    /// Delay between HTTP DLR webhook retries in seconds (default: 30).
    #[serde(default = "default_30")]
    pub dlr_retry_delay_secs: u64,
    /// Maximum retry attempts for HTTP DLR webhooks (default: 3).
    #[serde(default = "default_3_u32")]
    pub dlr_max_retries: u32,
    /// HTTP MO webhook request timeout in seconds (default: 30).
    #[serde(default = "default_30")]
    pub mo_http_timeout_secs: u64,
    /// Delay between HTTP MO webhook retries in seconds (default: 30).
    #[serde(default = "default_30")]
    pub mo_retry_delay_secs: u64,
    /// Maximum retry attempts for HTTP MO webhooks (default: 3).
    #[serde(default = "default_3_u32")]
    pub mo_max_retries: u32,
    /// Retry delay in seconds when an upstream connector is not currently ready (default: 30).
    #[serde(default = "default_30")]
    pub submit_not_ready_retry_secs: u64,
    /// Maximum message age in seconds while waiting for a connector before dead-lettering (default: 1200).
    #[serde(default = "default_1200")]
    pub submit_not_ready_max_age_secs: u64,
    /// TTL in seconds for cached `idempotency_key` outcomes (default: 86,400 = 24h; `0` disables).
    #[serde(default = "default_idempotency_ttl_secs")]
    pub idempotency_ttl_secs: u64,
    /// Maximum entry capacity for the in-memory `IdempotencyCache` (default: 100,000; `0` disables).
    #[serde(default = "default_idempotency_max_entries")]
    pub idempotency_max_entries: u64,
}

fn default_3_u32() -> u32 {
    3
}
fn default_1200() -> u64 {
    1200
}
fn default_idempotency_ttl_secs() -> u64 {
    EngineConfig::default().idempotency_ttl_secs
}
fn default_idempotency_max_entries() -> u64 {
    EngineConfig::default().idempotency_max_entries
}

impl Default for EngineTomlConfig {
    fn default() -> Self {
        let d = EngineConfig::default();
        Self {
            dlr_http_timeout_secs: d.dlr_http_timeout_secs,
            dlr_retry_delay_secs: d.dlr_retry_delay_secs,
            dlr_max_retries: d.dlr_max_retries,
            mo_http_timeout_secs: d.mo_http_timeout_secs,
            mo_retry_delay_secs: d.mo_retry_delay_secs,
            mo_max_retries: d.mo_max_retries,
            submit_not_ready_retry_secs: d.submit_not_ready_retry_secs,
            submit_not_ready_max_age_secs: d.submit_not_ready_max_age_secs,
            idempotency_ttl_secs: d.idempotency_ttl_secs,
            idempotency_max_entries: d.idempotency_max_entries,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    #[serde(default = "default_legacy_bind")]
    pub legacy_bind: SocketAddr,
    #[serde(default = "default_rest_bind")]
    pub rest_bind: SocketAddr,
    /// Optional shared PEM certificate chain for Legacy and REST/v2 HTTP listeners.
    #[serde(default, alias = "cert_path", skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<PathBuf>,
    /// Optional shared PEM private key for Legacy and REST/v2 HTTP listeners.
    #[serde(default, alias = "key_path", skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<PathBuf>,
    /// Optional per-listener PEM certificate chain override for Legacy HTTP (`:1401`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_tls_cert_path: Option<PathBuf>,
    /// Optional per-listener PEM private key override for Legacy HTTP (`:1401`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_tls_key_path: Option<PathBuf>,
    /// Optional per-listener PEM certificate chain override for REST/v2 HTTP (`:1402`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest_tls_cert_path: Option<PathBuf>,
    /// Optional per-listener PEM private key override for REST/v2 HTTP (`:1402`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest_tls_key_path: Option<PathBuf>,
    /// Expose `GET /metrics` on the Legacy HTTP listener (`:1401`). Defaults to `true`.
    #[serde(default = "default_true")]
    pub expose_metrics: bool,
    /// Optional dedicated listener address for `GET /metrics` & `GET /readyz` (e.g. `127.0.0.1:9100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_bind: Option<String>,
    /// Per-request HTTP timeout in seconds (`0` disables timeout; default `30`).
    #[serde(default = "default_http_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Maximum HTTP request body size in bytes (default: 2 MiB).
    #[serde(default = "default_http_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Maximum expanded recipients per `/secure/sendbatch` request (default: 10,000).
    #[serde(default = "default_http_max_batch_recipients")]
    pub max_batch_recipients: usize,
    /// Maximum items per `/v2/messages:batch` request (default: 10,000).
    #[serde(default = "default_http_max_v2_batch_items")]
    pub max_v2_batch_items: usize,
    /// Maximum concurrent background `/secure/sendbatch` jobs (default: 64).
    #[serde(default = "default_http_max_concurrent_batches")]
    pub max_concurrent_batches: usize,
    /// Maximum `schedule_at` delay horizon in seconds for `/secure/sendbatch` (default: 7 days = 604,800).
    #[serde(default = "default_http_max_schedule_horizon_secs")]
    pub max_schedule_horizon_secs: u64,
    /// Maximum failed Admin auth attempts per IP per minute before `429` (default: 10).
    #[serde(default = "default_admin_auth_max_failures_per_min")]
    pub admin_auth_max_failures_per_min: u32,
}

fn default_legacy_bind() -> SocketAddr {
    "0.0.0.0:1401".parse().expect("valid addr")
}

fn default_rest_bind() -> SocketAddr {
    "0.0.0.0:1402".parse().expect("valid addr")
}

fn default_http_request_timeout_secs() -> u64 {
    DEFAULT_HTTP_REQUEST_TIMEOUT.as_secs()
}

fn default_http_max_body_bytes() -> usize {
    DEFAULT_HTTP_MAX_BODY_BYTES
}

fn default_http_max_batch_recipients() -> usize {
    DEFAULT_MAX_BATCH_RECIPIENTS
}

fn default_http_max_v2_batch_items() -> usize {
    DEFAULT_MAX_V2_BATCH_ITEMS
}

fn default_http_max_concurrent_batches() -> usize {
    DEFAULT_MAX_CONCURRENT_BATCHES
}

fn default_http_max_schedule_horizon_secs() -> u64 {
    DEFAULT_MAX_SCHEDULE_HORIZON.as_secs()
}

fn default_admin_auth_max_failures_per_min() -> u32 {
    DEFAULT_ADMIN_AUTH_MAX_FAILURES_PER_MIN
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            legacy_bind: default_legacy_bind(),
            rest_bind: default_rest_bind(),
            tls_cert_path: None,
            tls_key_path: None,
            legacy_tls_cert_path: None,
            legacy_tls_key_path: None,
            rest_tls_cert_path: None,
            rest_tls_key_path: None,
            expose_metrics: true,
            metrics_bind: None,
            request_timeout_secs: default_http_request_timeout_secs(),
            max_body_bytes: default_http_max_body_bytes(),
            max_batch_recipients: default_http_max_batch_recipients(),
            max_v2_batch_items: default_http_max_v2_batch_items(),
            max_concurrent_batches: default_http_max_concurrent_batches(),
            max_schedule_horizon_secs: default_http_max_schedule_horizon_secs(),
            admin_auth_max_failures_per_min: default_admin_auth_max_failures_per_min(),
        }
    }
}

impl HttpConfig {
    pub fn to_server_options(&self, trusted_proxies: Vec<IpNet>) -> HttpServerOptions {
        HttpServerOptions {
            trusted_proxies,
            expose_metrics: self.expose_metrics,
            request_timeout: (self.request_timeout_secs > 0)
                .then(|| Duration::from_secs(self.request_timeout_secs)),
            max_body_bytes: self.max_body_bytes,
            max_batch_recipients: self.max_batch_recipients,
            max_v2_batch_items: self.max_v2_batch_items,
            max_concurrent_batches: self.max_concurrent_batches,
            max_schedule_horizon: Duration::from_secs(self.max_schedule_horizon_secs),
            cors_allowed_origins: Vec::new(),
            admin_auth_max_failures_per_min: self.admin_auth_max_failures_per_min,
            tls_reload_registry: None,
        }
    }

    pub fn legacy_tls_config(&self) -> Result<Option<HttpTlsConfig>> {
        if let Some((cert, key)) = resolve_tls_pair(
            "[http].legacy_tls",
            self.legacy_tls_cert_path.as_ref(),
            self.legacy_tls_key_path.as_ref(),
        )? {
            return Ok(Some(HttpTlsConfig::new(cert, key)));
        }
        Ok(resolve_tls_pair(
            "[http]",
            self.tls_cert_path.as_ref(),
            self.tls_key_path.as_ref(),
        )?
        .map(|(cert, key)| HttpTlsConfig::new(cert, key)))
    }

    pub fn rest_tls_config(&self) -> Result<Option<HttpTlsConfig>> {
        if let Some((cert, key)) = resolve_tls_pair(
            "[http].rest_tls",
            self.rest_tls_cert_path.as_ref(),
            self.rest_tls_key_path.as_ref(),
        )? {
            return Ok(Some(HttpTlsConfig::new(cert, key)));
        }
        Ok(resolve_tls_pair(
            "[http]",
            self.tls_cert_path.as_ref(),
            self.tls_key_path.as_ref(),
        )?
        .map(|(cert, key)| HttpTlsConfig::new(cert, key)))
    }

    pub fn parsed_metrics_bind(&self) -> Result<Option<SocketAddr>> {
        let Some(raw) = self
            .metrics_bind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let addr = raw
            .parse::<SocketAddr>()
            .with_context(|| format!("invalid [http].metrics_bind '{raw}'"))?;
        Ok(Some(addr))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmppServerSection {
    #[serde(default = "default_smpp_bind")]
    pub bind: SocketAddr,
    #[serde(default)]
    pub tls_bind: Option<SocketAddr>,
    /// Optional PEM certificate chain for native SMPP over TLS (legacy alias: `cert_path`).
    #[serde(default, alias = "cert_path", skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<PathBuf>,
    /// Optional PEM private key for native SMPP over TLS (legacy alias: `key_path`).
    #[serde(default, alias = "key_path", skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<PathBuf>,
    #[serde(default = "default_system_id")]
    pub system_id: String,
    #[serde(default = "default_30")]
    pub bind_timeout_secs: u64,
    #[serde(default = "default_30")]
    pub enquire_link_interval_secs: u64,
    #[serde(default = "default_300")]
    pub inactivity_timeout_secs: u64,
    #[serde(default = "default_60")]
    pub response_timeout_secs: u64,
    #[serde(default = "default_10")]
    pub pdu_read_timeout_secs: u64,
    #[serde(default = "default_256")]
    pub max_unauthenticated_conns: usize,
}

fn default_smpp_bind() -> SocketAddr {
    "0.0.0.0:2775".parse().expect("valid addr")
}
fn default_system_id() -> String {
    "smsg".to_owned()
}
fn default_10() -> u64 {
    10
}
fn default_30() -> u64 {
    30
}
fn default_60() -> u64 {
    60
}
fn default_300() -> u64 {
    300
}
fn default_256() -> usize {
    256
}

impl Default for SmppServerSection {
    fn default() -> Self {
        Self {
            bind: default_smpp_bind(),
            tls_bind: None,
            tls_cert_path: None,
            tls_key_path: None,
            system_id: default_system_id(),
            bind_timeout_secs: 30,
            enquire_link_interval_secs: 30,
            inactivity_timeout_secs: 300,
            response_timeout_secs: 60,
            pdu_read_timeout_secs: 10,
            max_unauthenticated_conns: 256,
        }
    }
}

impl SmppServerSection {
    pub fn tls_pair(&self) -> Result<Option<(PathBuf, PathBuf)>> {
        resolve_tls_pair(
            "[smpp_server]",
            self.tls_cert_path.as_ref(),
            self.tls_key_path.as_ref(),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcConfig {
    #[serde(default)]
    pub bind: Option<String>,
    /// Optional PEM certificate chain for native gRPC TLS.
    #[serde(default, alias = "cert_path", skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<PathBuf>,
    /// Optional PEM private key for native gRPC TLS.
    #[serde(default, alias = "key_path", skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<PathBuf>,
    /// Maximum number of messages accepted in a single `SubmitBatch` request (default: 10,000).
    #[serde(default = "default_grpc_max_batch_size")]
    pub max_batch_size: usize,
    /// Maximum concurrent RPCs allowed per HTTP/2 connection (default: 256).
    #[serde(default = "default_grpc_concurrency_limit_per_connection")]
    pub concurrency_limit_per_connection: usize,
    /// Per-RPC timeout in seconds (`0` disables timeout; default: 30).
    #[serde(default = "default_grpc_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Maximum decoded inbound gRPC message size in bytes (default: 16 MiB).
    #[serde(default = "default_grpc_max_decoding_message_size")]
    pub max_decoding_message_size: usize,
    /// Maximum concurrent in-flight submissions per `StreamSubmit` stream (default: 256).
    #[serde(default = "default_grpc_stream_max_in_flight")]
    pub stream_max_in_flight: usize,
}

fn default_grpc_max_batch_size() -> usize {
    MAX_GRPC_BATCH_SIZE
}

fn default_grpc_concurrency_limit_per_connection() -> usize {
    DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION
}

fn default_grpc_request_timeout_secs() -> u64 {
    DEFAULT_REQUEST_TIMEOUT.as_secs()
}

fn default_grpc_max_decoding_message_size() -> usize {
    DEFAULT_MAX_DECODING_MESSAGE_SIZE
}

fn default_grpc_stream_max_in_flight() -> usize {
    DEFAULT_STREAM_MAX_IN_FLIGHT
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            bind: None,
            tls_cert_path: None,
            tls_key_path: None,
            max_batch_size: default_grpc_max_batch_size(),
            concurrency_limit_per_connection: default_grpc_concurrency_limit_per_connection(),
            request_timeout_secs: default_grpc_request_timeout_secs(),
            max_decoding_message_size: default_grpc_max_decoding_message_size(),
            stream_max_in_flight: default_grpc_stream_max_in_flight(),
        }
    }
}

impl GrpcConfig {
    pub fn tls_config(&self) -> Result<Option<GrpcTlsConfig>> {
        Ok(resolve_tls_pair(
            "[grpc]",
            self.tls_cert_path.as_ref(),
            self.tls_key_path.as_ref(),
        )?
        .map(|(cert_pem_path, key_pem_path)| GrpcTlsConfig {
            cert_pem_path,
            key_pem_path,
        }))
    }

    pub fn to_server_config(
        &self,
        trusted_proxies: Vec<IpNet>,
        reloadable_tls: Option<ReloadableGrpcTls>,
    ) -> GrpcServerConfig {
        GrpcServerConfig {
            tls: None,
            reloadable_tls,
            trusted_proxies,
            max_batch_size: self.max_batch_size,
            concurrency_limit_per_connection: self.concurrency_limit_per_connection,
            request_timeout: (self.request_timeout_secs > 0)
                .then(|| Duration::from_secs(self.request_timeout_secs)),
            max_decoding_message_size: self.max_decoding_message_size,
            stream_max_in_flight: self.stream_max_in_flight,
            ..GrpcServerConfig::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterTomlConfig {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub nats_urls: Vec<String>,
    /// Optional NATS bearer token (overridden by `SMSG_NATS_TOKEN` env var when set and non-empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats_token: Option<String>,
    /// Optional NATS username (must be paired with `nats_password`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats_username: Option<String>,
    /// Optional NATS password (must be paired with `nats_username`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats_password: Option<String>,
    /// Optional path to a NATS `.creds` NKey/JWT credentials file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats_creds_path: Option<PathBuf>,
    /// Require TLS when connecting to NATS servers.
    #[serde(default)]
    pub nats_tls_enabled: bool,
    /// Optional custom PEM CA certificate bundle for verifying NATS TLS servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats_tls_ca_cert: Option<PathBuf>,
    #[serde(default)]
    pub postgres_url: String,
    #[serde(default = "default_stream_replicas")]
    pub stream_replicas: usize,
    #[serde(default = "default_lease_ttl_secs")]
    pub lease_ttl_secs: u64,
    #[serde(default = "default_lease_renew_secs")]
    pub lease_renew_secs: u64,
    #[serde(default = "default_self_fence_secs")]
    pub self_fence_secs: f64,
    #[serde(default = "default_credit_lease_chunk")]
    pub credit_lease_chunk: f64,
    #[serde(default = "default_credit_lease_ttl_secs")]
    pub credit_lease_ttl_secs: u64,
    /// Hard byte cap for the `SMSG_MT` JetStream stream (default: 4 GiB).
    #[serde(default = "default_mt_stream_max_bytes")]
    pub mt_stream_max_bytes: i64,
    /// Hard message count cap for the `SMSG_MT` JetStream stream (default: 10,000,000).
    #[serde(default = "default_mt_stream_max_msgs")]
    pub mt_stream_max_msgs: i64,
    /// Maximum retention age in seconds for the `SMSG_MT` stream (default: 7 days = 604,800).
    #[serde(default = "default_mt_stream_max_age_secs")]
    pub mt_stream_max_age_secs: u64,
    /// Hard byte cap for the `SMSG_DLQ` JetStream stream (default: 2 GiB).
    #[serde(default = "default_dlq_stream_max_bytes")]
    pub dlq_stream_max_bytes: i64,
    /// Hard message count cap for the `SMSG_DLQ` JetStream stream (default: 5,000,000).
    #[serde(default = "default_dlq_stream_max_msgs")]
    pub dlq_stream_max_msgs: i64,
    /// Maximum retention age in seconds for the `SMSG_DLQ` stream (default: 30 days = 2,592,000).
    #[serde(default = "default_dlq_stream_max_age_secs")]
    pub dlq_stream_max_age_secs: u64,
    /// TTL in hours for the `SMSG_DLR` KV bucket (default: 72).
    #[serde(default = "default_cluster_dlr_ttl_hours")]
    pub dlr_ttl_hours: u64,
    /// TTL in hours for the `SMSG_DLR_PENDING` KV bucket (default: 24).
    #[serde(default = "default_cluster_dlr_pending_ttl_hours")]
    pub dlr_pending_ttl_hours: u64,
    /// Maximum concurrent PostgreSQL connections in the cluster pool (default: 32).
    #[serde(default = "default_pg_max_connections")]
    pub pg_max_connections: u32,
}

fn default_stream_replicas() -> usize {
    1
}
fn default_lease_ttl_secs() -> u64 {
    15
}
fn default_lease_renew_secs() -> u64 {
    5
}
fn default_self_fence_secs() -> f64 {
    10.0
}
fn default_credit_lease_chunk() -> f64 {
    10.0
}
fn default_credit_lease_ttl_secs() -> u64 {
    60
}
fn default_mt_stream_max_bytes() -> i64 {
    ClusterStoreConfig::default().mt_stream_max_bytes
}
fn default_mt_stream_max_msgs() -> i64 {
    ClusterStoreConfig::default().mt_stream_max_msgs
}
fn default_mt_stream_max_age_secs() -> u64 {
    ClusterStoreConfig::default().mt_stream_max_age_secs
}
fn default_dlq_stream_max_bytes() -> i64 {
    ClusterStoreConfig::default().dlq_stream_max_bytes
}
fn default_dlq_stream_max_msgs() -> i64 {
    ClusterStoreConfig::default().dlq_stream_max_msgs
}
fn default_dlq_stream_max_age_secs() -> u64 {
    ClusterStoreConfig::default().dlq_stream_max_age_secs
}
fn default_cluster_dlr_ttl_hours() -> u64 {
    ClusterStoreConfig::default().dlr_ttl_hours
}
fn default_cluster_dlr_pending_ttl_hours() -> u64 {
    ClusterStoreConfig::default().dlr_pending_ttl_hours
}
fn default_pg_max_connections() -> u32 {
    ClusterStoreConfig::default().pg_max_connections
}

impl Default for ClusterTomlConfig {
    fn default() -> Self {
        Self {
            node_id: None,
            nats_urls: Vec::new(),
            nats_token: None,
            nats_username: None,
            nats_password: None,
            nats_creds_path: None,
            nats_tls_enabled: false,
            nats_tls_ca_cert: None,
            postgres_url: String::new(),
            stream_replicas: default_stream_replicas(),
            lease_ttl_secs: default_lease_ttl_secs(),
            lease_renew_secs: default_lease_renew_secs(),
            self_fence_secs: default_self_fence_secs(),
            credit_lease_chunk: default_credit_lease_chunk(),
            credit_lease_ttl_secs: default_credit_lease_ttl_secs(),
            mt_stream_max_bytes: default_mt_stream_max_bytes(),
            mt_stream_max_msgs: default_mt_stream_max_msgs(),
            mt_stream_max_age_secs: default_mt_stream_max_age_secs(),
            dlq_stream_max_bytes: default_dlq_stream_max_bytes(),
            dlq_stream_max_msgs: default_dlq_stream_max_msgs(),
            dlq_stream_max_age_secs: default_dlq_stream_max_age_secs(),
            dlr_ttl_hours: default_cluster_dlr_ttl_hours(),
            dlr_pending_ttl_hours: default_cluster_dlr_pending_ttl_hours(),
            pg_max_connections: default_pg_max_connections(),
        }
    }
}

impl ClusterTomlConfig {
    pub fn to_nats_client_config(&self) -> NatsClientConfig {
        NatsClientConfig {
            token: self
                .nats_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            username: self
                .nats_username
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            password: self
                .nats_password
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            creds_path: self
                .nats_creds_path
                .clone()
                .filter(|p| !p.as_os_str().is_empty()),
            tls_enabled: self.nats_tls_enabled,
            tls_ca_cert: self
                .nats_tls_ca_cert
                .clone()
                .filter(|p| !p.as_os_str().is_empty()),
        }
    }

    pub fn to_store_config(&self) -> ClusterStoreConfig {
        let node_id = self
            .node_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(CompactString::new)
            .or_else(|| {
                std::env::var("HOSTNAME")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .map(CompactString::from)
            })
            .unwrap_or_else(|| CompactString::from("node-1"));

        ClusterStoreConfig {
            node_id,
            nats_urls: self.nats_urls.clone(),
            postgres_url: self.postgres_url.clone(),
            stream_replicas: self.stream_replicas.max(1),
            lease_ttl_secs: self.lease_ttl_secs,
            lease_renew_secs: self.lease_renew_secs,
            self_fence_secs: self.self_fence_secs,
            credit_lease_chunk: Money::from_f64_rounded(self.credit_lease_chunk),
            credit_lease_ttl_secs: self.credit_lease_ttl_secs,
            mt_stream_max_bytes: self.mt_stream_max_bytes,
            mt_stream_max_msgs: self.mt_stream_max_msgs,
            mt_stream_max_age_secs: self.mt_stream_max_age_secs,
            dlq_stream_max_bytes: self.dlq_stream_max_bytes,
            dlq_stream_max_msgs: self.dlq_stream_max_msgs,
            dlq_stream_max_age_secs: self.dlq_stream_max_age_secs,
            dlr_ttl_hours: self.dlr_ttl_hours,
            dlr_pending_ttl_hours: self.dlr_pending_ttl_hours,
            pg_max_connections: self.pg_max_connections.max(1),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    #[serde(default = "default_admin_bind")]
    pub bind: SocketAddr,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub insecure_dev_admin: bool,
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
    /// Optional PEM certificate chain for native Admin HTTPS.
    #[serde(default, alias = "cert_path", skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<PathBuf>,
    /// Optional PEM private key for native Admin HTTPS.
    #[serde(default, alias = "key_path", skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<PathBuf>,
}

fn default_admin_bind() -> SocketAddr {
    "127.0.0.1:8991".parse().expect("valid addr")
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            bind: default_admin_bind(),
            token: None,
            insecure_dev_admin: false,
            cors_allowed_origins: Vec::new(),
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

impl AdminConfig {
    pub fn tls_config(&self) -> Result<Option<HttpTlsConfig>> {
        Ok(resolve_tls_pair(
            "[admin]",
            self.tls_cert_path.as_ref(),
            self.tls_key_path.as_ref(),
        )?
        .map(|(cert, key)| HttpTlsConfig::new(cert, key)))
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    #[serde(default)]
    pub allow_private_webhooks: bool,
    #[serde(default)]
    pub allowed_webhook_cidrs: Vec<IpNet>,
    /// Trusted reverse-proxy CIDRs or IP addresses allowed to supply client IPs via
    /// `X-Forwarded-For` / `X-Real-IP`. Empty by default.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Optional HMAC-SHA256 shared secret for signing outbound webhooks.
    /// Overridden by `SMSG_WEBHOOK_SIGNING_SECRET` when set and non-empty.
    #[serde(default)]
    pub webhook_signing_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatConfig {
    #[serde(default = "default_true")]
    pub jasmin_rest_quirks: bool,
    #[serde(default = "default_5")]
    pub long_content_max_parts: usize,
    #[serde(default = "default_split")]
    pub long_content_split: String,
    #[serde(default = "default_dlr_pdu")]
    pub dlr_pdu_mode: String,
    #[serde(default)]
    pub smpp_receipt_on_success_submit_sm_resp: bool,
    #[serde(default = "default_true")]
    pub billing_http: bool,
    #[serde(default = "default_true")]
    pub billing_smpps: bool,
    /// Refund upfront charges and `submit_sm_count` on permanent carrier rejection,
    /// validity expiry, or dead-lettering (default `true`).
    #[serde(default = "default_true")]
    pub refund_on_permanent_failure: bool,
}

fn default_true() -> bool {
    true
}
fn default_5() -> usize {
    5
}
fn default_split() -> String {
    "sar".to_owned()
}
fn default_dlr_pdu() -> String {
    "deliver_sm".to_owned()
}

impl Default for CompatConfig {
    fn default() -> Self {
        Self {
            jasmin_rest_quirks: true,
            long_content_max_parts: 5,
            long_content_split: default_split(),
            dlr_pdu_mode: default_dlr_pdu(),
            smpp_receipt_on_success_submit_sm_resp: false,
            billing_http: true,
            billing_smpps: true,
            refund_on_permanent_failure: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_level")]
    pub level: String,
    #[serde(default)]
    pub json: bool,
    #[serde(default = "default_true")]
    pub log_privacy: bool,
    /// Optional append-only JSONL file path for structured security & control-plane audit logs.
    /// Overridden by `SMSG_AUDIT_LOG_PATH` when set and non-empty.
    #[serde(default)]
    pub audit_log_path: Option<PathBuf>,
}

fn default_level() -> String {
    "info".to_owned()
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_level(),
            json: false,
            log_privacy: true,
            audit_log_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CdrTomlConfig {
    /// Master opt-in switch for structured CDR emission (default `false`: zero overhead).
    #[serde(default)]
    pub enabled: bool,
    /// Persist MT lifecycle rows in SQLite/PostgreSQL `submit_log` table.
    #[serde(default)]
    pub store_enabled: bool,
    /// Optional append-only JSONL file path for streaming CDR events.
    /// Overridden by `SMSG_CDR_JSONL_PATH` when set and non-empty.
    #[serde(default)]
    pub jsonl_path: Option<PathBuf>,
    /// NATS subject prefix when running in cluster mode with NATS connected (default `smsg.cdr`).
    #[serde(default = "default_cdr_nats_prefix")]
    pub nats_subject_prefix: String,
    /// Retention window in days for pruning old `submit_log` rows (`0` disables pruning).
    #[serde(default = "default_cdr_retention_days")]
    pub retention_days: u32,
    /// Include `short_message` in CDR events (redacted when `logging.log_privacy = true`).
    #[serde(default = "default_true")]
    pub log_body: bool,
}

fn default_cdr_nats_prefix() -> String {
    "smsg.cdr".to_owned()
}

fn default_cdr_retention_days() -> u32 {
    30
}

impl Default for CdrTomlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            store_enabled: false,
            jsonl_path: None,
            nats_subject_prefix: default_cdr_nats_prefix(),
            retention_days: default_cdr_retention_days(),
            log_body: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Optional OTLP HTTP trace exporter endpoint (e.g. `http://127.0.0.1:4318/v1/traces`).
    /// Overridden by `OTEL_EXPORTER_OTLP_ENDPOINT` when set and non-empty.
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// Logical OpenTelemetry `service.name` resource attribute.
    /// Overridden by `OTEL_SERVICE_NAME` when set and non-empty.
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Trace sampling ratio in `0.0..=1.0` (defaults to `1.0`).
    #[serde(default = "default_sample_ratio")]
    pub sample_ratio: f64,
}

fn default_service_name() -> String {
    "smsg-rs".to_owned()
}

fn default_sample_ratio() -> f64 {
    1.0
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            service_name: default_service_name(),
            sample_ratio: default_sample_ratio(),
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapConfig {
    #[serde(default)]
    pub groups: Vec<BootstrapGroup>,
    #[serde(default)]
    pub users: Vec<BootstrapUser>,
    #[serde(default)]
    pub smpp_connectors: Vec<BootstrapSmppConnector>,
    #[serde(default)]
    pub http_connectors: Vec<BootstrapHttpConnector>,
    #[serde(default)]
    pub filters: Vec<BootstrapFilter>,
    #[serde(default)]
    pub mt_routes: Vec<BootstrapMtRoute>,
    #[serde(default)]
    pub mo_routes: Vec<BootstrapMoRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapFilter {
    pub fid: String,
    pub filter: FilterDef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapGroup {
    pub gid: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapUser {
    pub uid: String,
    pub gid: String,
    pub username: String,
    /// Plaintext password, PHC Argon2id string (`$argon2id$...`), or legacy Jasmin MD5 (`md5:<32-hex>`).
    pub password: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub balance: Option<f64>,
    #[serde(default)]
    pub early_decrement_percent: Option<u8>,
    #[serde(default)]
    pub sms_count: Option<u64>,
    #[serde(default)]
    pub http_throughput: Option<f64>,
    #[serde(default)]
    pub smpps_throughput: Option<f64>,
    #[serde(default)]
    pub max_bindings: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_bulk: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSmppConnector {
    pub cid: String,
    pub host: String,
    pub port: u16,
    #[serde(default = "default_binds")]
    pub binds: u16,
    #[serde(default = "default_max_window")]
    pub max_window: u16,
    #[serde(default = "default_smpp_user")]
    pub username: String,
    #[serde(default = "default_smpp_pass")]
    pub password: String,
    #[serde(default)]
    pub bind_mode: BindMode,
    #[serde(default)]
    pub submit_throughput: f64,
    #[serde(default)]
    pub dlr_msgid_base: u8,
    #[serde(default)]
    pub auto_detect_ton_npi: bool,
    #[serde(default = "default_true")]
    pub send_more_messages_to_send: bool,
    #[serde(default = "default_true")]
    pub apply_ton_npi_on_unknown: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_smpp_interface_version"
    )]
    pub interface_version: Option<u8>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_binds() -> u16 {
    1
}
fn default_max_window() -> u16 {
    256
}
fn default_smpp_user() -> String {
    "smppclient".to_owned()
}
fn default_smpp_pass() -> String {
    "password".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapHttpConnector {
    pub cid: String,
    pub base_url: String,
    #[serde(default = "default_post")]
    pub method: HttpMethod,
}

fn default_post() -> HttpMethod {
    HttpMethod::Post
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapMtWeightedTarget {
    #[serde(alias = "connector")]
    pub cid: String,
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapMoWeightedTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_cid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smpps_user: Option<String>,
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapMtRoute {
    #[serde(default)]
    pub order: u32,
    #[serde(default = "default_route_kind")]
    pub kind: String,
    #[serde(default)]
    pub cid: Option<String>,
    #[serde(default)]
    pub cids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<BootstrapMtWeightedTarget>,
    #[serde(default)]
    pub rate: f64,
    #[serde(default)]
    pub filters: Vec<FilterDef>,
}

fn default_route_kind() -> String {
    "default".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapMoRoute {
    #[serde(default)]
    pub order: u32,
    #[serde(default = "default_route_kind")]
    pub kind: String,
    #[serde(default)]
    pub http_cid: Option<String>,
    #[serde(default)]
    pub smpps_user: Option<String>,
    #[serde(default)]
    pub http_cids: Vec<String>,
    #[serde(default)]
    pub smpps_users: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<BootstrapMoWeightedTarget>,
    #[serde(default)]
    pub filters: Vec<FilterDef>,
}

impl AppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Self::load_with_env(path, |key| std::env::var(key).ok())
    }

    pub fn load_with_env(
        path: impl AsRef<Path>,
        env_get: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self> {
        let cfg = Self::parse_with_env(path, env_get)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads `smsg.toml` for offline database migration (`smsg db migrate`), enforcing strict TOML
    /// parsing (`deny_unknown_fields`), `schema_version == 1`, and database mode validation without
    /// requiring runtime-only listener secrets such as `SMSG_ADMIN_TOKEN`.
    pub fn load_for_db_migrate(path: impl AsRef<Path>) -> Result<Self> {
        Self::load_with_env_for_db_migrate(path, |key| std::env::var(key).ok())
    }

    pub fn load_with_env_for_db_migrate(
        path: impl AsRef<Path>,
        env_get: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self> {
        let cfg = Self::parse_with_env(path, env_get)?;
        cfg.validate_schema_version()?;
        match cfg.mode.as_str() {
            "standalone" => {}
            "cluster" => {
                let cluster = cfg
                    .cluster
                    .as_ref()
                    .context("mode = \"cluster\" requires a [cluster] configuration section")?;
                if cluster.postgres_url.trim().is_empty() {
                    bail!("[cluster].postgres_url (or SMSG_POSTGRES_URL) must be non-empty");
                }
            }
            other => {
                bail!("unsupported mode '{other}': expected 'standalone' or 'cluster'");
            }
        }
        Ok(cfg)
    }

    fn parse_with_env(
        path: impl AsRef<Path>,
        mut env_get: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read config file {}", path.as_ref().display()))?;
        let mut cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.as_ref().display()))?;
        cfg.deprecation_warnings = detect_deprecated_tls_keys(&raw);

        if let Some(env_tok) = env_get("SMSG_ADMIN_TOKEN")
            && !env_tok.is_empty()
        {
            cfg.admin.token = Some(env_tok);
        }

        if let Some(env_secret) = env_get("SMSG_WEBHOOK_SIGNING_SECRET")
            && !env_secret.is_empty()
        {
            cfg.security.webhook_signing_secret = Some(env_secret);
        }

        if let Some(env_audit_path) = env_get("SMSG_AUDIT_LOG_PATH")
            && !env_audit_path.is_empty()
        {
            cfg.logging.audit_log_path = Some(PathBuf::from(env_audit_path));
        }

        if let Some(env_cdr_jsonl) = env_get("SMSG_CDR_JSONL_PATH")
            && !env_cdr_jsonl.is_empty()
        {
            cfg.cdr.jsonl_path = Some(PathBuf::from(env_cdr_jsonl));
        }

        if let Some(env_otlp) = env_get("OTEL_EXPORTER_OTLP_ENDPOINT")
            && !env_otlp.is_empty()
        {
            cfg.telemetry.otlp_endpoint = Some(env_otlp);
        }

        if let Some(env_service) = env_get("OTEL_SERVICE_NAME")
            && !env_service.is_empty()
        {
            cfg.telemetry.service_name = env_service;
        }

        if let Some(ref mut cluster) = cfg.cluster {
            if let Some(env_node_id) = env_get("SMSG_NODE_ID")
                && !env_node_id.is_empty()
            {
                cluster.node_id = Some(env_node_id);
            }
            if let Some(env_pg) = env_get("SMSG_POSTGRES_URL")
                && !env_pg.is_empty()
            {
                cluster.postgres_url = env_pg;
            }
            if let Some(env_nats_token) = env_get("SMSG_NATS_TOKEN")
                && !env_nats_token.is_empty()
            {
                cluster.nats_token = Some(env_nats_token);
            }
        }

        Ok(cfg)
    }

    pub fn effective_admin_token(&self) -> Option<String> {
        self.admin
            .token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(ToOwned::to_owned)
    }

    /// Parses and returns all configured trusted reverse-proxy CIDRs/IPs (merging
    /// `[security].trusted_proxies` and top-level `trusted_proxies`).
    pub fn parsed_trusted_proxies(&self) -> Result<Vec<IpNet>> {
        let combined = self
            .security
            .trusted_proxies
            .iter()
            .chain(self.trusted_proxies.iter());
        let parsed = TrustedProxies::from_strings(combined)
            .context("invalid CIDR or IP address in trusted_proxies")?;
        Ok(parsed.as_slice().to_vec())
    }

    fn validate_schema_version(&self) -> Result<()> {
        if self.schema_version != CURRENT_SCHEMA_VERSION {
            bail!(
                "unsupported config schema_version {}: expected {} (this version of smsg only supports schema_version = {})",
                self.schema_version,
                CURRENT_SCHEMA_VERSION,
                CURRENT_SCHEMA_VERSION
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_schema_version()?;

        match self.mode.as_str() {
            "standalone" => {}
            "cluster" => {
                let cluster = self
                    .cluster
                    .as_ref()
                    .context("mode = \"cluster\" requires a [cluster] configuration section")?;
                if cluster.nats_urls.is_empty() {
                    bail!("[cluster].nats_urls must contain at least one NATS URL");
                }
                if cluster.postgres_url.trim().is_empty() {
                    bail!("[cluster].postgres_url (or SMSG_POSTGRES_URL) must be non-empty");
                }
                let has_user = cluster
                    .nats_username
                    .as_deref()
                    .is_some_and(|s| !s.is_empty());
                let has_pass = cluster
                    .nats_password
                    .as_deref()
                    .is_some_and(|s| !s.is_empty());
                if has_user != has_pass {
                    bail!(
                        "[cluster].nats_username and [cluster].nats_password must both be set when using NATS user/password auth"
                    );
                }
                if cluster.stream_replicas == 0 {
                    bail!("[cluster].stream_replicas must be >= 1");
                }
                if cluster.lease_ttl_secs == 0 {
                    bail!("[cluster].lease_ttl_secs must be >= 1");
                }
                if cluster.lease_renew_secs == 0
                    || cluster.lease_renew_secs >= cluster.lease_ttl_secs
                {
                    bail!(
                        "[cluster].lease_renew_secs ({}) must be >= 1 and strictly less than [cluster].lease_ttl_secs ({})",
                        cluster.lease_renew_secs,
                        cluster.lease_ttl_secs
                    );
                }
                if !cluster.self_fence_secs.is_finite() || cluster.self_fence_secs <= 0.0 {
                    bail!("[cluster].self_fence_secs must be finite and > 0");
                }
                if !cluster.credit_lease_chunk.is_finite() || cluster.credit_lease_chunk <= 0.0 {
                    bail!("[cluster].credit_lease_chunk must be finite and > 0");
                }
                if cluster.credit_lease_ttl_secs == 0 {
                    bail!("[cluster].credit_lease_ttl_secs must be >= 1");
                }
                if cluster.dlr_ttl_hours == 0 {
                    bail!("[cluster].dlr_ttl_hours must be >= 1");
                }
                if cluster.dlr_pending_ttl_hours == 0 {
                    bail!("[cluster].dlr_pending_ttl_hours must be >= 1");
                }
                if cluster.pg_max_connections == 0 {
                    bail!("[cluster].pg_max_connections must be >= 1");
                }
                if cluster.mt_stream_max_bytes < -1 {
                    bail!("[cluster].mt_stream_max_bytes must be >= -1");
                }
                if cluster.mt_stream_max_msgs < -1 {
                    bail!("[cluster].mt_stream_max_msgs must be >= -1");
                }
                if cluster.dlq_stream_max_bytes < -1 {
                    bail!("[cluster].dlq_stream_max_bytes must be >= -1");
                }
                if cluster.dlq_stream_max_msgs < -1 {
                    bail!("[cluster].dlq_stream_max_msgs must be >= -1");
                }
            }
            other => {
                bail!("unsupported mode '{other}': expected 'standalone' or 'cluster'");
            }
        }
        if let Some(ref addr) = self.grpc.bind {
            addr.parse::<SocketAddr>()
                .with_context(|| format!("invalid [grpc].bind '{addr}'"))?;
        }
        let _ = self.http.legacy_tls_config()?;
        let _ = self.http.rest_tls_config()?;
        let _ = self.http.parsed_metrics_bind()?;
        let _ = self.admin.tls_config()?;
        let _ = self.grpc.tls_config()?;
        let smpp_tls = self.smpp_server.tls_pair()?;
        let _ = self.parsed_trusted_proxies()?;

        if !self.admin.insecure_dev_admin {
            let Some(token) = self.effective_admin_token() else {
                bail!(
                    "refusing to start: [admin].token (or SMSG_ADMIN_TOKEN env var) must be set unless [admin].insecure_dev_admin = true"
                );
            };
            if KNOWN_PLACEHOLDER_ADMIN_TOKENS.contains(&token.as_str()) {
                bail!(
                    "refusing to start: [admin].token is set to a known placeholder value; set a strong random token (or SMSG_ADMIN_TOKEN env var) or explicitly enable [admin].insecure_dev_admin = true for local dev"
                );
            }
        }
        if self.smpp_server.tls_bind.is_some() && smpp_tls.is_none() {
            bail!("[smpp_server].tls_bind requires both tls_cert_path and tls_key_path");
        }
        if !self.telemetry.sample_ratio.is_finite()
            || !(0.0..=1.0).contains(&self.telemetry.sample_ratio)
        {
            bail!(
                "invalid [telemetry].sample_ratio {}: must be within 0.0..=1.0",
                self.telemetry.sample_ratio
            );
        }

        // Storage, WAL, DLR, Engine, HTTP, and gRPC tuning validation.
        if self.storage.sqlite_max_connections == 0 {
            bail!("[storage].sqlite_max_connections must be >= 1");
        }
        let _ = self.wal.parse_sync_mode()?;
        if self.wal.segment_max_bytes == 0 {
            bail!("[wal].segment_max_bytes must be >= 1");
        }
        if self.wal.segment_max_entries == 0 {
            bail!("[wal].segment_max_entries must be >= 1");
        }
        if self.wal.group_commit_max_msgs == 0 {
            bail!("[wal].group_commit_max_msgs must be >= 1");
        }
        if self.wal.channel_capacity == 0 {
            bail!("[wal].channel_capacity must be >= 1");
        }
        if self.dlr.retention_hours == 0 {
            bail!("[dlr].retention_hours must be >= 1");
        }
        if self.engine.dlr_http_timeout_secs == 0 {
            bail!("[engine].dlr_http_timeout_secs must be >= 1");
        }
        if self.engine.mo_http_timeout_secs == 0 {
            bail!("[engine].mo_http_timeout_secs must be >= 1");
        }
        if self.engine.submit_not_ready_retry_secs == 0 {
            bail!("[engine].submit_not_ready_retry_secs must be >= 1");
        }
        if self.engine.submit_not_ready_max_age_secs == 0 {
            bail!("[engine].submit_not_ready_max_age_secs must be >= 1");
        }
        if self.http.max_body_bytes == 0 {
            bail!("[http].max_body_bytes must be >= 1");
        }
        if self.http.max_batch_recipients == 0 {
            bail!("[http].max_batch_recipients must be >= 1");
        }
        if self.http.max_v2_batch_items == 0 {
            bail!("[http].max_v2_batch_items must be >= 1");
        }
        if self.http.max_concurrent_batches == 0 {
            bail!("[http].max_concurrent_batches must be >= 1");
        }
        if self.http.admin_auth_max_failures_per_min == 0 {
            bail!("[http].admin_auth_max_failures_per_min must be >= 1");
        }
        if self.grpc.max_batch_size == 0 {
            bail!("[grpc].max_batch_size must be >= 1");
        }
        if self.grpc.concurrency_limit_per_connection == 0 {
            bail!("[grpc].concurrency_limit_per_connection must be >= 1");
        }
        if self.grpc.max_decoding_message_size == 0 {
            bail!("[grpc].max_decoding_message_size must be >= 1");
        }
        if self.grpc.stream_max_in_flight == 0 {
            bail!("[grpc].stream_max_in_flight must be >= 1");
        }

        let _ = self.parse_split_method()?;
        let _ = self.parse_dlr_pdu_mode()?;
        Ok(())
    }

    fn parse_split_method(&self) -> Result<SplitMethod> {
        match self.compat.long_content_split.to_ascii_lowercase().as_str() {
            "sar" => Ok(SplitMethod::Sar),
            "udh" | "udh8" => Ok(SplitMethod::Udh8),
            other => bail!("invalid compat.long_content_split '{other}': expected 'sar' or 'udh'"),
        }
    }

    fn parse_dlr_pdu_mode(&self) -> Result<DlrPduMode> {
        match self.compat.dlr_pdu_mode.to_ascii_lowercase().as_str() {
            "deliver_sm" => Ok(DlrPduMode::DeliverSm),
            "data_sm" => Ok(DlrPduMode::DataSm),
            other => {
                bail!("invalid compat.dlr_pdu_mode '{other}': expected 'deliver_sm' or 'data_sm'")
            }
        }
    }

    pub fn to_standalone_store_config(&self) -> StandaloneStoreConfig {
        self.storage.to_standalone_store_config()
    }

    pub fn to_wal_config(&self) -> Result<WalConfig> {
        self.wal.to_wal_config()
    }

    pub fn to_dlr_config(&self) -> DlrConfig {
        self.dlr.to_dlr_config()
    }

    pub fn to_engine_config(&self) -> Result<EngineConfig> {
        Ok(EngineConfig {
            billing_http: self.compat.billing_http,
            billing_smpps: self.compat.billing_smpps,
            long_content_max_parts: self.compat.long_content_max_parts,
            long_content_split: self.parse_split_method()?,
            dlr_pdu_mode: self.parse_dlr_pdu_mode()?,
            smpp_receipt_on_success_submit_sm_resp: self
                .compat
                .smpp_receipt_on_success_submit_sm_resp,
            dlr_http_timeout_secs: self.engine.dlr_http_timeout_secs,
            dlr_retry_delay_secs: self.engine.dlr_retry_delay_secs,
            dlr_max_retries: self.engine.dlr_max_retries,
            mo_http_timeout_secs: self.engine.mo_http_timeout_secs,
            mo_retry_delay_secs: self.engine.mo_retry_delay_secs,
            mo_max_retries: self.engine.mo_max_retries,
            submit_not_ready_retry_secs: self.engine.submit_not_ready_retry_secs,
            submit_not_ready_max_age_secs: self.engine.submit_not_ready_max_age_secs,
            allow_private_webhooks: self.security.allow_private_webhooks,
            allowed_webhook_cidrs: self.security.allowed_webhook_cidrs.clone(),
            log_privacy: self.logging.log_privacy,
            jasmin_rest_quirks: self.compat.jasmin_rest_quirks,
            refund_on_permanent_failure: self.compat.refund_on_permanent_failure,
            webhook_signing_secret: self
                .security
                .webhook_signing_secret
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            audit_log_path: self
                .logging
                .audit_log_path
                .clone()
                .filter(|p| !p.as_os_str().is_empty()),
            cdr: CdrConfig {
                enabled: self.cdr.enabled,
                store_enabled: self.cdr.store_enabled,
                jsonl_path: self
                    .cdr
                    .jsonl_path
                    .clone()
                    .filter(|p| !p.as_os_str().is_empty()),
                nats_subject_prefix: self.cdr.nats_subject_prefix.clone(),
                retention_days: self.cdr.retention_days,
                log_body: self.cdr.log_body,
            },
            idempotency_ttl_secs: self.engine.idempotency_ttl_secs,
            idempotency_max_entries: self.engine.idempotency_max_entries,
        })
    }

    pub fn to_smpp_server_config(&self) -> SmppServerConfig {
        SmppServerConfig {
            system_id: CompactString::new(&self.smpp_server.system_id),
            max_unauthenticated_conns: self.smpp_server.max_unauthenticated_conns,
            bind_timeout: Duration::from_secs(self.smpp_server.bind_timeout_secs),
            enquire_link_interval: Duration::from_secs(self.smpp_server.enquire_link_interval_secs),
            inactivity_timeout: Duration::from_secs(self.smpp_server.inactivity_timeout_secs),
            response_timeout: Duration::from_secs(self.smpp_server.response_timeout_secs),
            pdu_read_timeout: Duration::from_secs(self.smpp_server.pdu_read_timeout_secs),
            ..Default::default()
        }
    }

    /// Idempotently seeds `[bootstrap]` entities into `engine.config_store` and reloads the snapshot.
    pub async fn apply_bootstrap(&self, engine: &GatewayEngine) -> Result<()> {
        let mut seeded = 0usize;

        for g in &self.bootstrap.groups {
            let gid = Gid::new(&g.gid)?;
            if engine.config_store.get_group(&gid).await?.is_none() {
                engine
                    .config_store
                    .upsert_group(&Group {
                        gid,
                        enabled: g.enabled,
                    })
                    .await?;
                seeded += 1;
            }
        }

        for u in &self.bootstrap.users {
            let uid = Uid::new(&u.uid)?;
            if engine.config_store.get_user(&uid).await?.is_none() {
                let gid = Gid::new(&u.gid)?;
                let username = validate_username(&u.username)?;
                let password = if u.password.starts_with("$argon2") {
                    PasswordHash::Argon2id(u.password.clone())
                } else if let Some(md5_hex) = u.password.strip_prefix("md5:") {
                    PasswordHash::from_legacy_md5_hex(md5_hex).with_context(|| {
                        format!(
                            "invalid legacy MD5 hex password for bootstrap user '{}'",
                            u.uid
                        )
                    })?
                } else {
                    let plain = u.password.clone();
                    tokio::task::spawn_blocking(move || PasswordHash::hash_argon2(&plain))
                        .await
                        .context("argon2 join error")?
                        .map_err(|e| anyhow::anyhow!("argon2 hash error: {e}"))?
                };
                let mut user = User::new(uid, gid, username, password);
                user.enabled = u.enabled;
                user.mt.quotas.balance = u.balance.map(Money::from_f64_rounded);
                user.mt.quotas.early_decrement_percent = u.early_decrement_percent;
                user.mt.quotas.submit_sm_count = u.sms_count;
                user.mt.quotas.http_throughput = u.http_throughput;
                user.mt.quotas.smpps_throughput = u.smpps_throughput;
                user.smpps.max_bindings = u.max_bindings;
                if let Some(http_bulk) = u.http_bulk {
                    user.mt.authorizations.http_bulk = http_bulk;
                }
                engine.config_store.upsert_user(&user).await?;
                seeded += 1;
            }
        }

        for c in &self.bootstrap.smpp_connectors {
            let cid = Cid::new(&c.cid)?;
            if engine
                .config_store
                .get_smpp_connector(&cid)
                .await?
                .is_none()
            {
                let mut cfg = SmppClientConfig::new(cid, &c.host, c.port);
                cfg.binds = c.binds.max(1);
                cfg.max_window = c.max_window.max(1);
                cfg.username = CompactString::new(&c.username);
                cfg.password = CompactString::new(&c.password);
                cfg.bind_mode = c.bind_mode;
                cfg.submit_throughput = c.submit_throughput;
                cfg.dlr_msgid_base =
                    DlrMsgIdBase::from_u8(c.dlr_msgid_base).unwrap_or(DlrMsgIdBase::Same);
                cfg.auto_detect_ton_npi = c.auto_detect_ton_npi;
                cfg.send_more_messages_to_send = c.send_more_messages_to_send;
                cfg.apply_ton_npi_on_unknown = c.apply_ton_npi_on_unknown;
                cfg.interface_version = c.interface_version;
                cfg.enabled = c.enabled;
                engine.config_store.upsert_smpp_connector(&cfg).await?;
                seeded += 1;
            }
        }

        for h in &self.bootstrap.http_connectors {
            let cid = Cid::new(&h.cid)?;
            if engine
                .config_store
                .get_http_connector(&cid)
                .await?
                .is_none()
            {
                engine
                    .config_store
                    .upsert_http_connector(&HttpConnector {
                        cid,
                        base_url: h.base_url.clone(),
                        method: h.method,
                    })
                    .await?;
                seeded += 1;
            }
        }

        let existing_filters: std::collections::HashSet<Fid> = engine
            .config_store
            .list_filters()
            .await?
            .into_iter()
            .map(|f| f.fid)
            .collect();
        for f in &self.bootstrap.filters {
            let fid = Fid::new(&f.fid)?;
            if existing_filters.contains(&fid) {
                continue;
            }
            engine
                .config_store
                .upsert_filter(&FilterRecord {
                    fid,
                    kind: CompactString::new("filter"),
                    payload_json: serde_json::to_string(&f.filter)?,
                })
                .await?;
            seeded += 1;
        }

        let existing_mt: std::collections::HashSet<u32> = engine
            .config_store
            .list_mt_routes()
            .await?
            .into_iter()
            .map(|r| r.order)
            .collect();
        for r in &self.bootstrap.mt_routes {
            if existing_mt.contains(&r.order) {
                continue;
            }
            let kind = match r.kind.to_ascii_lowercase().as_str() {
                "default" => {
                    let cid = Cid::new(
                        r.cid
                            .as_deref()
                            .context("bootstrap mt_route kind='default' requires 'cid'")?,
                    )?;
                    MtRouteKind::Default(cid)
                }
                "static" => {
                    let cid = Cid::new(
                        r.cid
                            .as_deref()
                            .context("bootstrap mt_route kind='static' requires 'cid'")?,
                    )?;
                    MtRouteKind::Static(cid)
                }
                "roundrobin" | "random_roundrobin" => {
                    let cids: Result<Vec<_>, _> = r.cids.iter().map(Cid::new).collect();
                    MtRouteKind::RandomRoundrobin(cids?)
                }
                "failover" => {
                    let cids: Result<Vec<_>, _> = r.cids.iter().map(Cid::new).collect();
                    MtRouteKind::Failover(cids?)
                }
                "weighted" | "weighted_random" => {
                    let targets: Result<Vec<_>, _> = r
                        .targets
                        .iter()
                        .map(|t| {
                            Ok::<_, anyhow::Error>(WeightedTarget::new(Cid::new(&t.cid)?, t.weight))
                        })
                        .collect();
                    MtRouteKind::Weighted(targets?)
                }
                other => bail!("invalid bootstrap mt_route kind '{other}'"),
            };
            let route = MtRoute {
                order: r.order,
                filters: r.filters.clone(),
                kind,
                rate: Money::from_f64_rounded(r.rate),
            };
            route.validate()?;
            engine
                .config_store
                .upsert_mt_route(&MtRouteRecord {
                    order: route.order,
                    kind: CompactString::new("mt_route"),
                    payload_json: serde_json::to_string(&route)?,
                })
                .await?;
            seeded += 1;
        }

        let existing_mo: std::collections::HashSet<u32> = engine
            .config_store
            .list_mo_routes()
            .await?
            .into_iter()
            .map(|r| r.order)
            .collect();
        for r in &self.bootstrap.mo_routes {
            if existing_mo.contains(&r.order) {
                continue;
            }
            let kind = match r.kind.to_ascii_lowercase().as_str() {
                "default" => {
                    let target = if let Some(ref cid) = r.http_cid {
                        MoConnectorRef::Http(Cid::new(cid)?)
                    } else if let Some(ref user) = r.smpps_user {
                        MoConnectorRef::Smpps(CompactString::new(user))
                    } else {
                        bail!("bootstrap mo_route requires 'http_cid' or 'smpps_user'");
                    };
                    MoRouteKind::Default(target)
                }
                "static" => {
                    let target = if let Some(ref cid) = r.http_cid {
                        MoConnectorRef::Http(Cid::new(cid)?)
                    } else if let Some(ref user) = r.smpps_user {
                        MoConnectorRef::Smpps(CompactString::new(user))
                    } else {
                        bail!("bootstrap mo_route requires 'http_cid' or 'smpps_user'");
                    };
                    MoRouteKind::Static(target)
                }
                "roundrobin" | "random_roundrobin" => {
                    let mut targets = Vec::new();
                    for cid in &r.http_cids {
                        targets.push(MoConnectorRef::Http(Cid::new(cid)?));
                    }
                    for user in &r.smpps_users {
                        targets.push(MoConnectorRef::Smpps(CompactString::new(user)));
                    }
                    if let Some(ref cid) = r.http_cid {
                        targets.push(MoConnectorRef::Http(Cid::new(cid)?));
                    }
                    if let Some(ref user) = r.smpps_user {
                        targets.push(MoConnectorRef::Smpps(CompactString::new(user)));
                    }
                    MoRouteKind::RandomRoundrobin(targets)
                }
                "failover" => {
                    let mut targets = Vec::new();
                    for cid in &r.http_cids {
                        targets.push(MoConnectorRef::Http(Cid::new(cid)?));
                    }
                    for user in &r.smpps_users {
                        targets.push(MoConnectorRef::Smpps(CompactString::new(user)));
                    }
                    MoRouteKind::Failover(targets)
                }
                "weighted" | "weighted_random" => {
                    let mut targets = Vec::with_capacity(r.targets.len());
                    for t in &r.targets {
                        let connector = match (t.http_cid.as_deref(), t.smpps_user.as_deref()) {
                            (Some(cid), None) => MoConnectorRef::Http(Cid::new(cid)?),
                            (None, Some(user)) => MoConnectorRef::Smpps(CompactString::new(user)),
                            (Some(_), Some(_)) => bail!(
                                "bootstrap weighted mo_route target cannot specify both 'http_cid' and 'smpps_user'"
                            ),
                            (None, None) => bail!(
                                "bootstrap weighted mo_route target requires 'http_cid' or 'smpps_user'"
                            ),
                        };
                        targets.push(WeightedTarget::new(connector, t.weight));
                    }
                    MoRouteKind::Weighted(targets)
                }
                other => bail!("invalid bootstrap mo_route kind '{other}'"),
            };
            let route = MoRoute {
                order: r.order,
                filters: r.filters.clone(),
                kind,
            };
            match route.validate() {
                Ok(()) => {}
                Err(RouterError::MixedFailoverConnectors) if route.order > 0 => {}
                Err(RouterError::MixedFailoverConnectors) => {
                    return Err(RouterError::InvalidOrder {
                        order: 0,
                        reason: "order 0 is strictly reserved for Default routes",
                    }
                    .into());
                }
                Err(err) => return Err(err.into()),
            }
            engine
                .config_store
                .upsert_mo_route(&MoRouteRecord {
                    order: route.order,
                    kind: CompactString::new("mo_route"),
                    payload_json: serde_json::to_string(&route)?,
                })
                .await?;
            seeded += 1;
        }

        if seeded > 0 {
            info!(seeded, "applied bootstrap seed entities");
        }
        engine.reload_snapshot().await?;
        Ok(())
    }
}
