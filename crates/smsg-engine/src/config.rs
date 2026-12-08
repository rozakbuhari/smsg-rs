use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use smsg_sms::{DlrPduMode, SplitMethod};
use std::path::PathBuf;

/// Runtime configuration for the opt-in structured CDR event stream and `submit_log` store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrConfig {
    /// Master switch for CDR event emission (default `false`: zero overhead when disabled).
    #[serde(default)]
    pub enabled: bool,
    /// Persist MT lifecycle rows in SQLite (standalone) or PostgreSQL (cluster) `submit_log`.
    #[serde(default)]
    pub store_enabled: bool,
    /// Optional append-only JSONL file path for streaming CDR events.
    #[serde(default)]
    pub jsonl_path: Option<PathBuf>,
    /// NATS subject prefix when running in cluster mode with NATS connected (default `smsg.cdr`).
    #[serde(default = "default_cdr_nats_prefix")]
    pub nats_subject_prefix: String,
    /// Retention window in days for pruning old `submit_log` rows (`0` disables pruning).
    #[serde(default = "default_cdr_retention_days")]
    pub retention_days: u32,
    /// Include `short_message` in CDR events (still redacted when `log_privacy = true`).
    #[serde(default = "default_true")]
    pub log_body: bool,
}

fn default_cdr_nats_prefix() -> String {
    "smsg.cdr".to_owned()
}

fn default_cdr_retention_days() -> u32 {
    30
}

fn default_true() -> bool {
    true
}

fn default_idempotency_ttl_secs() -> u64 {
    86_400
}

fn default_idempotency_max_entries() -> u64 {
    100_000
}

impl Default for CdrConfig {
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

/// Core runtime configuration for [`crate::GatewayEngine`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    /// Charge user balance / SMS count on HTTP `/send` submissions.
    pub billing_http: bool,
    /// Charge user balance / SMS count on SMPP Server `submit_sm` / `data_sm`.
    pub billing_smpps: bool,
    /// Maximum multipart segments allowed when splitting long HTTP SMS content.
    pub long_content_max_parts: usize,
    /// Multipart segmentation strategy (`Sar` or `Udh8`).
    pub long_content_split: SplitMethod,
    /// Outbound SMPP PDU mode for ESME delivery receipts (`DeliverSm` or `DataSm`).
    pub dlr_pdu_mode: DlrPduMode,
    /// If `true`, emit a synthetic `ACCEPTD` receipt to the ESME on upstream `submit_sm_resp` OK.
    pub smpp_receipt_on_success_submit_sm_resp: bool,
    /// HTTP DLR webhook request timeout in seconds.
    pub dlr_http_timeout_secs: u64,
    /// Delay between HTTP DLR webhook retries in seconds.
    pub dlr_retry_delay_secs: u64,
    /// Maximum retry attempts for HTTP DLR webhooks.
    pub dlr_max_retries: u32,
    /// HTTP MO webhook request timeout in seconds.
    pub mo_http_timeout_secs: u64,
    /// Delay between HTTP MO webhook retries in seconds.
    pub mo_retry_delay_secs: u64,
    /// Maximum retry attempts for HTTP MO webhooks.
    pub mo_max_retries: u32,
    /// Retry delay in seconds when an upstream connector is not currently bound/ready.
    pub submit_not_ready_retry_secs: u64,
    /// Maximum message age in seconds while waiting for a connector to become ready before dead-lettering.
    pub submit_not_ready_max_age_secs: u64,
    /// Allow webhook/interceptor/MO/DLR callbacks to private/loopback/link-local IPs.
    pub allow_private_webhooks: bool,
    /// Additional CIDRs explicitly allowed for webhook callbacks when `allow_private_webhooks` is `false`.
    pub allowed_webhook_cidrs: Vec<IpNet>,
    /// Redact message content in logs as `** <N> byte content **`.
    pub log_privacy: bool,
    /// Preserve Jasmin REST API compatibility quirks.
    pub jasmin_rest_quirks: bool,
    /// Refund upfront (`early_charge`) and `submit_sm_count` on permanent carrier reject,
    /// validity expiry, or dead-lettering (matches `smsg_core::money::BillingPolicy`).
    #[serde(default = "default_true")]
    pub refund_on_permanent_failure: bool,
    /// Optional shared secret for signing outbound DLR, MO, and interceptor webhooks with HMAC-SHA256.
    #[serde(default)]
    pub webhook_signing_secret: Option<String>,
    /// Optional append-only JSONL file path for structured security & control-plane audit logs.
    #[serde(default)]
    pub audit_log_path: Option<PathBuf>,
    /// Opt-in structured CDR event stream and persistent `submit_log` settings.
    #[serde(default)]
    pub cdr: CdrConfig,
    /// Time-to-live (in seconds) for cached `idempotency_key` submission outcomes (default `86_400` = 24h).
    #[serde(default = "default_idempotency_ttl_secs")]
    pub idempotency_ttl_secs: u64,
    /// Maximum bounded entry capacity for the in-memory `IdempotencyCache` (default `100_000`).
    #[serde(default = "default_idempotency_max_entries")]
    pub idempotency_max_entries: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            billing_http: true,
            billing_smpps: true,
            long_content_max_parts: 5,
            long_content_split: SplitMethod::Sar,
            dlr_pdu_mode: DlrPduMode::DeliverSm,
            smpp_receipt_on_success_submit_sm_resp: false,
            dlr_http_timeout_secs: 30,
            dlr_retry_delay_secs: 30,
            dlr_max_retries: 3,
            mo_http_timeout_secs: 30,
            mo_retry_delay_secs: 30,
            mo_max_retries: 3,
            submit_not_ready_retry_secs: 30,
            submit_not_ready_max_age_secs: 1200,
            allow_private_webhooks: false,
            allowed_webhook_cidrs: Vec::new(),
            log_privacy: true,
            jasmin_rest_quirks: true,
            refund_on_permanent_failure: true,
            webhook_signing_secret: None,
            audit_log_path: None,
            cdr: CdrConfig::default(),
            idempotency_ttl_secs: default_idempotency_ttl_secs(),
            idempotency_max_entries: default_idempotency_max_entries(),
        }
    }
}
