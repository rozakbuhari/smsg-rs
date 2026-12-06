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
pub use log::{ClusterMessageLog, ClusterQueuePayload};

use crate::error::{StoreError, StoreResult};
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use smsg_core::Money;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;

/// Configuration for the distributed NATS JetStream + PostgreSQL cluster backend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

/// Connects to NATS JetStream and PostgreSQL, initializes all cluster schemas, streams,
/// and KV buckets, and returns ready-to-use `ClusterStores`.
pub async fn connect_cluster_stores(cfg: &ClusterStoreConfig) -> StoreResult<ClusterStores> {
    if cfg.nats_urls.is_empty() {
        return Err(StoreError::Cluster(
            "cluster.nats_urls must contain at least one NATS URL".into(),
        ));
    }

    let addrs: Vec<async_nats::ServerAddr> = cfg
        .nats_urls
        .iter()
        .map(|raw| {
            raw.parse::<async_nats::ServerAddr>()
                .map_err(|e| StoreError::Nats(format!("invalid NATS URL '{raw}': {e}")))
        })
        .collect::<StoreResult<Vec<_>>>()?;

    let nats = async_nats::ConnectOptions::new()
        .client_capacity(8192)
        .connect(addrs.clone())
        .await
        .map_err(|e| StoreError::Nats(format!("connect NATS: {e}")))?;
    let jetstream = async_nats::jetstream::new(nats.clone());

    let egress_nats = async_nats::ConnectOptions::new()
        .client_capacity(8192)
        .connect(addrs)
        .await
        .map_err(|e| StoreError::Nats(format!("connect NATS egress: {e}")))?;
    let egress_jetstream = async_nats::jetstream::new(egress_nats);

    let pg_pool = PgPoolOptions::new()
        .max_connections(32)
        .connect(&cfg.postgres_url)
        .await?;

    let config_store = Arc::new(
        ClusterConfigStore::new(pg_pool.clone(), nats.clone(), cfg.node_id.clone()).await?,
    );
    let message_log = Arc::new(
        ClusterMessageLog::new_with_egress(
            jetstream.clone(),
            egress_jetstream,
            cfg.stream_replicas,
        )
        .await?,
    );
    let dlr_store = Arc::new(ClusterDlrStore::new(jetstream.clone(), cfg.stream_replicas).await?);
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
