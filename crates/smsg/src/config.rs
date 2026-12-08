use anyhow::{Context, Result, bail};
use compact_str::CompactString;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use smsg_core::{
    BindMode, Cid, DlrMsgIdBase, Fid, Gid, Group, HttpConnector, HttpMethod, MoConnectorRef, Money,
    PasswordHash, SmppClientConfig, Uid, User, deserialize_opt_smpp_interface_version,
    validate_username,
};
use smsg_engine::{CdrConfig, EngineConfig, GatewayEngine};
use smsg_grpc::GrpcTlsConfig;
use smsg_http::{HttpTlsConfig, TrustedProxies};
use smsg_router::{
    FilterDef, MoRoute, MoRouteKind, MtRoute, MtRouteKind, RouterError, WeightedTarget,
};
use smsg_smpp::SmppServerConfig;
use smsg_sms::{DlrPduMode, SplitMethod};
use smsg_store::{
    ClusterStoreConfig, ConfigStore, FilterRecord, MoRouteRecord, MtRouteRecord, NatsClientConfig,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::info;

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
pub struct AppConfig {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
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
}

fn default_mode() -> String {
    "standalone".to_owned()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/smsg")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

fn default_legacy_bind() -> SocketAddr {
    "0.0.0.0:1401".parse().expect("valid addr")
}

fn default_rest_bind() -> SocketAddr {
    "0.0.0.0:1402".parse().expect("valid addr")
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
        }
    }
}

impl HttpConfig {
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
pub struct SmppServerSection {
    #[serde(default = "default_smpp_bind")]
    pub bind: SocketAddr,
    #[serde(default)]
    pub tls_bind: Option<SocketAddr>,
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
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
            cert_path: None,
            key_path: None,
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

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct GrpcConfig {
    #[serde(default)]
    pub bind: Option<String>,
    /// Optional PEM certificate chain for native gRPC TLS.
    #[serde(default, alias = "cert_path", skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<PathBuf>,
    /// Optional PEM private key for native gRPC TLS.
    #[serde(default, alias = "key_path", skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<PathBuf>,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct BootstrapFilter {
    pub fid: String,
    pub filter: FilterDef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapGroup {
    pub gid: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct BootstrapMtWeightedTarget {
    #[serde(alias = "connector")]
    pub cid: String,
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapMoWeightedTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_cid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smpps_user: Option<String>,
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        mut env_get: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read config file {}", path.as_ref().display()))?;
        let mut cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.as_ref().display()))?;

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

        cfg.validate()?;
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

    pub fn validate(&self) -> Result<()> {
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
        if self.smpp_server.tls_bind.is_some()
            && (self.smpp_server.cert_path.is_none() || self.smpp_server.key_path.is_none())
        {
            bail!("[smpp_server].tls_bind requires both cert_path and key_path");
        }
        if !self.telemetry.sample_ratio.is_finite()
            || !(0.0..=1.0).contains(&self.telemetry.sample_ratio)
        {
            bail!(
                "invalid [telemetry].sample_ratio {}: must be within 0.0..=1.0",
                self.telemetry.sample_ratio
            );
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
            ..Default::default()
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
