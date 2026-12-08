pub mod cdr;
pub mod config;
pub mod dlr;
pub mod ledger;
pub mod log;

pub use cdr::{ClusterCdrStore, init_pg_cdr_schema};
pub use config::{
    CLUSTER_CONFIG_CHANGED_SUBJECT, ClusterConfigStore, ConfigChangeEvent, init_pg_config_schema,
};
pub use dlr::ClusterDlrStore;
pub use ledger::{ClusterLedger, init_pg_ledger_schema};
pub use log::{ClusterMessageLog, ClusterQueuePayload, ClusterStreamLimits};

use crate::error::{StoreError, StoreResult};
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use smsg_core::Money;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Optional structured NATS authentication and TLS settings for cluster connections.
#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatsClientConfig {
    /// Static NATS bearer token authentication.
    #[serde(default)]
    pub token: Option<String>,
    /// NATS username (must be paired with `password`).
    #[serde(default)]
    pub username: Option<String>,
    /// NATS password (must be paired with `username`).
    #[serde(default)]
    pub password: Option<String>,
    /// Path to a NATS `.creds` NKey/JWT credentials file.
    #[serde(default)]
    pub creds_path: Option<PathBuf>,
    /// Require TLS when connecting to NATS servers.
    #[serde(default)]
    pub tls_enabled: bool,
    /// Optional custom PEM CA certificate bundle for verifying NATS TLS servers.
    #[serde(default)]
    pub tls_ca_cert: Option<PathBuf>,
}

impl fmt::Debug for NatsClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NatsClientConfig")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("creds_path", &self.creds_path)
            .field("tls_enabled", &self.tls_enabled)
            .field("tls_ca_cert", &self.tls_ca_cert)
            .finish()
    }
}

fn default_mt_stream_max_bytes() -> i64 {
    4 * 1024 * 1024 * 1024
}

fn default_mt_stream_max_msgs() -> i64 {
    10_000_000
}

fn default_mt_stream_max_age_secs() -> u64 {
    7 * 86_400
}

fn default_dlq_stream_max_bytes() -> i64 {
    2 * 1024 * 1024 * 1024
}

fn default_dlq_stream_max_msgs() -> i64 {
    5_000_000
}

fn default_dlq_stream_max_age_secs() -> u64 {
    30 * 86_400
}

fn default_dlr_ttl_hours() -> u64 {
    72
}

fn default_dlr_pending_ttl_hours() -> u64 {
    24
}

fn default_pg_max_connections() -> u32 {
    32
}

fn redact_url_userinfo(raw: &str) -> String {
    let Some(scheme_end) = raw.find("://") else {
        return raw.to_owned();
    };
    let rest = &raw[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some(at) = authority.rfind('@') {
        format!("{}://[REDACTED]@{}", &raw[..scheme_end], &rest[at + 1..])
    } else {
        raw.to_owned()
    }
}

/// Configuration for the distributed NATS JetStream + PostgreSQL cluster backend.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ClusterStoreConfig {
    pub node_id: CompactString,
    pub nats_urls: Vec<String>,
    pub postgres_url: String,
    pub stream_replicas: usize,
    pub lease_ttl_secs: u64,
    pub lease_renew_secs: u64,
    pub self_fence_secs: f64,
    pub credit_lease_chunk: Money,
    pub credit_lease_ttl_secs: u64,
    /// Hard byte cap for the `SMSG_MT` JetStream WorkQueue stream (default: 4 GiB).
    #[serde(default = "default_mt_stream_max_bytes")]
    pub mt_stream_max_bytes: i64,
    /// Hard message count cap for the `SMSG_MT` JetStream WorkQueue stream (default: 10,000,000).
    #[serde(default = "default_mt_stream_max_msgs")]
    pub mt_stream_max_msgs: i64,
    /// Maximum retention age in seconds for the `SMSG_MT` stream (default: 7 days).
    #[serde(default = "default_mt_stream_max_age_secs")]
    pub mt_stream_max_age_secs: u64,
    /// Hard byte cap for the `SMSG_DLQ` JetStream stream (default: 2 GiB).
    #[serde(default = "default_dlq_stream_max_bytes")]
    pub dlq_stream_max_bytes: i64,
    /// Hard message count cap for the `SMSG_DLQ` JetStream stream (default: 5,000,000).
    #[serde(default = "default_dlq_stream_max_msgs")]
    pub dlq_stream_max_msgs: i64,
    /// Maximum retention age in seconds for the `SMSG_DLQ` stream (default: 30 days).
    #[serde(default = "default_dlq_stream_max_age_secs")]
    pub dlq_stream_max_age_secs: u64,
    /// TTL in hours for the `SMSG_DLR` KV bucket (default: 72 hours).
    #[serde(default = "default_dlr_ttl_hours")]
    pub dlr_ttl_hours: u64,
    /// TTL in hours for the `SMSG_DLR_PENDING` KV bucket (default: 24 hours).
    #[serde(default = "default_dlr_pending_ttl_hours")]
    pub dlr_pending_ttl_hours: u64,
    /// Maximum concurrent PostgreSQL connections in the cluster pool (default: 32).
    #[serde(default = "default_pg_max_connections")]
    pub pg_max_connections: u32,
}

impl fmt::Debug for ClusterStoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_nats: Vec<String> = self
            .nats_urls
            .iter()
            .map(|u| redact_url_userinfo(u))
            .collect();
        f.debug_struct("ClusterStoreConfig")
            .field("node_id", &self.node_id)
            .field("nats_urls", &redacted_nats)
            .field("postgres_url", &redact_url_userinfo(&self.postgres_url))
            .field("stream_replicas", &self.stream_replicas)
            .field("lease_ttl_secs", &self.lease_ttl_secs)
            .field("lease_renew_secs", &self.lease_renew_secs)
            .field("self_fence_secs", &self.self_fence_secs)
            .field("credit_lease_chunk", &self.credit_lease_chunk)
            .field("credit_lease_ttl_secs", &self.credit_lease_ttl_secs)
            .field("mt_stream_max_bytes", &self.mt_stream_max_bytes)
            .field("mt_stream_max_msgs", &self.mt_stream_max_msgs)
            .field("mt_stream_max_age_secs", &self.mt_stream_max_age_secs)
            .field("dlq_stream_max_bytes", &self.dlq_stream_max_bytes)
            .field("dlq_stream_max_msgs", &self.dlq_stream_max_msgs)
            .field("dlq_stream_max_age_secs", &self.dlq_stream_max_age_secs)
            .field("dlr_ttl_hours", &self.dlr_ttl_hours)
            .field("dlr_pending_ttl_hours", &self.dlr_pending_ttl_hours)
            .field("pg_max_connections", &self.pg_max_connections)
            .finish()
    }
}

impl Default for ClusterStoreConfig {
    fn default() -> Self {
        Self {
            node_id: CompactString::from("node-1"),
            nats_urls: vec!["nats://127.0.0.1:4222".to_string()],
            postgres_url: "postgres://smsg:smsg@127.0.0.1:5432/smsg".to_string(),
            stream_replicas: 1,
            lease_ttl_secs: 15,
            lease_renew_secs: 5,
            self_fence_secs: 10.0,
            credit_lease_chunk: Money::from_micros(10_000_000),
            credit_lease_ttl_secs: 60,
            mt_stream_max_bytes: default_mt_stream_max_bytes(),
            mt_stream_max_msgs: default_mt_stream_max_msgs(),
            mt_stream_max_age_secs: default_mt_stream_max_age_secs(),
            dlq_stream_max_bytes: default_dlq_stream_max_bytes(),
            dlq_stream_max_msgs: default_dlq_stream_max_msgs(),
            dlq_stream_max_age_secs: default_dlq_stream_max_age_secs(),
            dlr_ttl_hours: default_dlr_ttl_hours(),
            dlr_pending_ttl_hours: default_dlr_pending_ttl_hours(),
            pg_max_connections: default_pg_max_connections(),
        }
    }
}

/// Connected cluster storage handles backed by NATS JetStream and PostgreSQL.
#[derive(Clone)]
pub struct ClusterStores {
    pub nats: async_nats::Client,
    pub jetstream: async_nats::jetstream::Context,
    pub pg_pool: PgPool,
    pub config_store: Arc<ClusterConfigStore>,
    pub message_log: Arc<ClusterMessageLog>,
    pub dlr_store: Arc<ClusterDlrStore>,
    pub ledger: Arc<ClusterLedger>,
}

/// Redacts embedded userinfo (`scheme://user:pass@host`) from a NATS URL for safe logging/errors.
pub(crate) fn redact_nats_url(raw: &str) -> String {
    if let Some(scheme_end) = raw.find("://") {
        let rest = &raw[scheme_end + 3..];
        if let Some(at_pos) = rest.find('@') {
            return format!("{}://***@{}", &raw[..scheme_end], &rest[at_pos + 1..]);
        }
    }
    raw.to_string()
}

/// Builds `async_nats::ConnectOptions` from structured [`NatsClientConfig`] auth and TLS settings.
pub async fn build_nats_connect_options(
    nats_cfg: &NatsClientConfig,
) -> StoreResult<async_nats::ConnectOptions> {
    let mut opts = async_nats::ConnectOptions::new().client_capacity(8192);

    if let Some(ref creds_path) = nats_cfg.creds_path {
        let contents = tokio::fs::read_to_string(creds_path).await.map_err(|e| {
            StoreError::Nats(format!(
                "read NATS credentials file '{}': {e}",
                creds_path.display()
            ))
        })?;
        let has_jwt = contents.contains("-----BEGIN NATS USER JWT-----");
        let has_seed = contents.contains("-----BEGIN USER NKEY SEED-----");
        if !has_jwt || !has_seed {
            return Err(StoreError::Cluster(format!(
                "NATS credentials file '{}' is missing required JWT or NKEY SEED block",
                creds_path.display()
            )));
        }
        // `async_nats`'s decorated `.creds` parser requires a trailing newline after the closing
        // marker; normalize here so files saved without a final '\n' still load cleanly.
        let normalized = if contents.ends_with('\n') {
            contents
        } else {
            format!("{contents}\n")
        };
        opts = opts.credentials(&normalized).map_err(|e| {
            StoreError::Cluster(format!(
                "invalid NATS credentials file '{}': {e}",
                creds_path.display()
            ))
        })?;
    } else if let Some(ref token) = nats_cfg.token {
        if token.is_empty() {
            return Err(StoreError::Cluster(
                "NATS auth token must not be empty".into(),
            ));
        }
        opts = opts.token(token.clone());
    } else {
        match (&nats_cfg.username, &nats_cfg.password) {
            (Some(user), Some(pass)) => {
                opts = opts.user_and_password(user.clone(), pass.clone());
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(StoreError::Cluster(
                    "NATS username and password must both be set when using user/password auth"
                        .into(),
                ));
            }
            (None, None) => {}
        }
    }

    if let Some(ref ca_cert) = nats_cfg.tls_ca_cert {
        if !ca_cert.exists() {
            return Err(StoreError::Cluster(format!(
                "NATS TLS CA certificate '{}' does not exist",
                ca_cert.display()
            )));
        }
        opts = opts
            .add_root_certificates(ca_cert.clone())
            .require_tls(true);
    } else if nats_cfg.tls_enabled {
        opts = opts.require_tls(true);
    }

    Ok(opts)
}

/// Connects to NATS JetStream and PostgreSQL using default NATS client options, initializes
/// all cluster schemas, streams, and KV buckets, and returns ready-to-use `ClusterStores`.
pub async fn connect_cluster_stores(cfg: &ClusterStoreConfig) -> StoreResult<ClusterStores> {
    connect_cluster_stores_with_nats(cfg, &NatsClientConfig::default()).await
}

/// Connects to NATS JetStream (with optional structured auth & TLS) and PostgreSQL, initializes
/// all cluster schemas, streams, and KV buckets, and returns ready-to-use `ClusterStores`.
pub async fn connect_cluster_stores_with_nats(
    cfg: &ClusterStoreConfig,
    nats_cfg: &NatsClientConfig,
) -> StoreResult<ClusterStores> {
    if cfg.nats_urls.is_empty() {
        return Err(StoreError::Cluster(
            "cluster.nats_urls must contain at least one NATS URL".into(),
        ));
    }

    let addrs: Vec<async_nats::ServerAddr> = cfg
        .nats_urls
        .iter()
        .map(|raw| {
            raw.parse::<async_nats::ServerAddr>().map_err(|e| {
                StoreError::Nats(format!("invalid NATS URL '{}': {e}", redact_nats_url(raw)))
            })
        })
        .collect::<StoreResult<Vec<_>>>()?;

    let nats_opts = build_nats_connect_options(nats_cfg).await?;
    let egress_opts = build_nats_connect_options(nats_cfg).await?;

    let nats = nats_opts
        .connect(addrs.clone())
        .await
        .map_err(|e| StoreError::Nats(format!("connect NATS: {e}")))?;
    let jetstream = async_nats::jetstream::new(nats.clone());

    let egress_nats = egress_opts
        .connect(addrs)
        .await
        .map_err(|e| StoreError::Nats(format!("connect NATS egress: {e}")))?;
    let egress_jetstream = async_nats::jetstream::new(egress_nats);

    let pg_pool = PgPoolOptions::new()
        .max_connections(cfg.pg_max_connections.max(1))
        .connect(&cfg.postgres_url)
        .await?;

    let stream_limits = ClusterStreamLimits {
        mt_max_bytes: cfg.mt_stream_max_bytes,
        mt_max_msgs: cfg.mt_stream_max_msgs,
        mt_max_age: Duration::from_secs(cfg.mt_stream_max_age_secs),
        dlq_max_bytes: cfg.dlq_stream_max_bytes,
        dlq_max_msgs: cfg.dlq_stream_max_msgs,
        dlq_max_age: Duration::from_secs(cfg.dlq_stream_max_age_secs),
    };

    let config_store = Arc::new(
        ClusterConfigStore::new(pg_pool.clone(), nats.clone(), cfg.node_id.clone()).await?,
    );
    let message_log = Arc::new(
        ClusterMessageLog::new_with_egress_and_limits(
            jetstream.clone(),
            egress_jetstream,
            cfg.stream_replicas,
            stream_limits,
        )
        .await?,
    );
    let dlr_store = Arc::new(
        ClusterDlrStore::new_with_ttls(
            jetstream.clone(),
            cfg.stream_replicas,
            cfg.dlr_ttl_hours,
            cfg.dlr_pending_ttl_hours,
        )
        .await?,
    );
    let ledger = Arc::new(
        ClusterLedger::new(
            pg_pool.clone(),
            cfg.node_id.clone(),
            cfg.credit_lease_chunk,
            Duration::from_secs(cfg.credit_lease_ttl_secs),
        )
        .await?,
    );

    Ok(ClusterStores {
        nats,
        jetstream,
        pg_pool,
        config_store,
        message_log,
        dlr_store,
        ledger,
    })
}
