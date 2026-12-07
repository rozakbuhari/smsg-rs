//! Core SMS Gateway Engine: 9-step Jasmin-compatible MT pipeline, SMPP client pool &
//! egress worker, DLR correlation & throwers, MO reassembly & throwers, webhook
//! interceptors, SSRF protection, and SMPP server handler integration.

pub mod audit;
pub mod cdr;
pub mod cluster_ha;
pub mod config;
pub mod dlr;
pub mod egress;
pub mod ingress;
pub mod interceptor;
pub mod mo;
pub mod privacy;
pub mod security;
pub mod smpp_handler;
pub mod throwers;

pub use audit::{AuditEvent, AuditLogger};
pub use cdr::{CdrEvent, CdrEventKind, CdrPipeline, format_status_code};
pub use cluster_ha::{ClusterEsmeRouter, ClusterMoReassembler, ConnectorLeaseController};
pub use config::{CdrConfig, EngineConfig};
pub use egress::{ConnectorManager, submit_error_retrial_policy};
pub use ingress::{
    BalanceResult, HttpApiStats, MtSource, MtSubmitRequest, MtSubmitResult, RateCheckResult,
    UserRateLimiters, effective_quotas,
};
pub use interceptor::{
    InterceptOutcome, InterceptorClient, InterceptorMode, InterceptorPayload, InterceptorResponse,
    InterceptorUserQuotas,
};
pub use privacy::redact_content;
pub use security::{
    DEFAULT_INTERCEPTOR_MAX_BYTES, DEFAULT_WEBHOOK_ACK_MAX_BYTES, MAX_LOG_BODY_EXCERPT_BYTES,
    SsrfSafeResolver, TRACEPARENT_HEADER, WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER,
    build_ssrf_safe_client, is_ip_blocked, normalize_ip, read_bounded_body,
    read_bounded_body_truncating, sanitize_log_excerpt, sign_webhook_payload,
    try_build_ssrf_safe_client, validate_webhook_url, verify_webhook_signature,
};
pub use smpp_handler::EngineSmppServerHandler;
pub use throwers::{
    DLR_THROWER_USER_AGENT, HttpDlrPayload, HttpMoPayload, JASMIN_ACK_BODY, MO_THROWER_USER_AGENT,
    throw_http_dlr, throw_http_dlr_with_client, throw_http_dlr_with_tlvs, throw_http_mo,
    throw_http_mo_with_client,
};

use futures_util::StreamExt;
use smsg_core::{AuthCache, GatewayError, Uid};
use smsg_router::{
    CompiledTable, GatewaySnapshot, InterceptorRule, MoRoute, MtRoute, SnapshotStore,
};
use smsg_smpp::{SmppServerRegistry, SmppServerStats};
use smsg_sms::MoReassembler;
use smsg_store::{
    AnyCdrStore, AnyConfigStore, AnyDlrStore, AnyLedger, AnyMessageLog, CdrStore, ClusterCdrStore,
    ConfigStore, DlrConfig, DlrStore, InterceptorDirection, NatsClientConfig, StandaloneCdrStore,
    StandaloneConfigStore, StandaloneDlrStore, StandaloneLedger, StandaloneMessageLog, WalConfig,
    open_sqlite_pool,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Unified gateway engine facade owning snapshots, durable WAL/DLR/Ledger/Config stores,
/// authentication cache, upstream SMPP connector pools, SMPP server registry/stats,
/// HTTP API stats, webhook interceptors, and MO reassembler.
pub struct GatewayEngine {
    pub config: EngineConfig,
    pub snapshots: Arc<SnapshotStore>,
    pub message_log: Arc<AnyMessageLog>,
    pub dlr_store: Arc<AnyDlrStore>,
    pub ledger: Arc<AnyLedger>,
    pub config_store: Arc<AnyConfigStore>,
    pub auth_cache: Arc<AuthCache>,
    pub connectors: Arc<ConnectorManager>,
    pub smpp_registry: Arc<SmppServerRegistry>,
    pub smpp_stats: Arc<SmppServerStats>,
    pub http_stats: Arc<HttpApiStats>,
    pub audit: Arc<AuditLogger>,
    pub cdr: Arc<CdrPipeline>,
    pub interceptor_client: Arc<InterceptorClient>,
    pub mo_reassembler: Arc<MoReassembler>,
    pub cluster_mode: bool,
    pub lease_controller: Option<Arc<ConnectorLeaseController>>,
    pub cluster_esme_router: Option<Arc<ClusterEsmeRouter>>,
    nats_client: Option<async_nats::Client>,
    reload_lock: AsyncMutex<()>,
    rate_limiters: Arc<UserRateLimiters>,
    cancel: CancellationToken,
}

impl GatewayEngine {
    /// Constructs a [`GatewayEngine`] from pre-opened standalone stores and configuration.
    pub fn new(
        config: EngineConfig,
        message_log: Arc<StandaloneMessageLog>,
        dlr_store: Arc<StandaloneDlrStore>,
        ledger: Arc<StandaloneLedger>,
        config_store: Arc<StandaloneConfigStore>,
    ) -> Arc<Self> {
        Self::new_with_backends(
            config,
            AnyMessageLog::standalone(message_log),
            AnyDlrStore::standalone(dlr_store),
            AnyLedger::standalone(ledger),
            AnyConfigStore::standalone(config_store),
        )
    }

    /// Constructs a [`GatewayEngine`] from polymorphic standalone or cluster store backends.
    pub fn new_with_backends(
        config: EngineConfig,
        message_log: Arc<AnyMessageLog>,
        dlr_store: Arc<AnyDlrStore>,
        ledger: Arc<AnyLedger>,
        config_store: Arc<AnyConfigStore>,
    ) -> Arc<Self> {
        let cdr = Arc::new(CdrPipeline::new(config.cdr.clone(), None, None));
        Self::new_with_backends_and_cdr(config, message_log, dlr_store, ledger, config_store, cdr)
    }

    /// Constructs a [`GatewayEngine`] with an explicit [`CdrPipeline`] (e.g. backed by SQLite/PostgreSQL).
    pub fn new_with_backends_and_cdr(
        config: EngineConfig,
        message_log: Arc<AnyMessageLog>,
        dlr_store: Arc<AnyDlrStore>,
        ledger: Arc<AnyLedger>,
        config_store: Arc<AnyConfigStore>,
        cdr: Arc<CdrPipeline>,
    ) -> Arc<Self> {
        let snapshots = Arc::new(SnapshotStore::default());
        {
            let log_ref = message_log.clone();
            ledger.attach_wal_seq_provider(Arc::new(move || log_ref.last_wal_seq()));
        }
        let auth_cache = Arc::new(AuthCache::default());
        let smpp_registry = Arc::new(SmppServerRegistry::new());
        let smpp_stats = Arc::new(SmppServerStats::new());
        let http_stats = Arc::new(HttpApiStats::default());
        let audit = Arc::new(AuditLogger::new(config.audit_log_path.as_deref()));
        let interceptor_client = Arc::new(InterceptorClient::new_with_signing(
            config.allow_private_webhooks,
            config.allowed_webhook_cidrs.clone(),
            config.webhook_signing_secret.clone(),
        ));
        let mo_reassembler = Arc::new(MoReassembler::default());
        let rate_limiters = Arc::new(UserRateLimiters::default());
        let cancel = CancellationToken::new();

        let connectors = Arc::new(ConnectorManager::new(
            snapshots.clone(),
            message_log.clone(),
            dlr_store.clone(),
            ledger.clone(),
            smpp_registry.clone(),
            interceptor_client.clone(),
            mo_reassembler.clone(),
            cdr.clone(),
            config.clone(),
        ));

        let engine = Arc::new(Self {
            config,
            snapshots,
            message_log,
            dlr_store,
            ledger,
            config_store,
            auth_cache,
            connectors,
            smpp_registry,
            smpp_stats,
            http_stats,
            audit,
            cdr,
            interceptor_client,
            mo_reassembler,
            cluster_mode: false,
            lease_controller: None,
            cluster_esme_router: None,
            nats_client: None,
            reload_lock: AsyncMutex::new(()),
            rate_limiters,
            cancel,
        });

        // Spawn lightweight background housekeeping (MO reassembly TTL, DLR hourly eviction,
        // consistent ledger checkpointing, and optional CDR retention pruning).
        let bg_cancel = engine.cancel.clone();
        let bg_reassembler = engine.mo_reassembler.clone();
        let bg_dlr = engine.dlr_store.clone();
        let bg_ledger = engine.ledger.clone();
        let bg_log = engine.message_log.clone();
        let bg_cdr = engine.cdr.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut ticks: u64 = 0;
            loop {
                tokio::select! {
                    _ = bg_cancel.cancelled() => break,
                    _ = interval.tick() => {
                        ticks = ticks.wrapping_add(1);
                        let _ = bg_reassembler.evict_expired();
                        let _ = bg_dlr.evict_expired_hours().await;
                        if let Err(err) = checkpoint_ledger_consistent(&bg_ledger, &bg_log).await {
                            warn!(error = %err, "background consistent ledger checkpoint failed");
                        }
                        // Prune expired CDR rows once per hour (120 * 30s) when configured.
                        if ticks.is_multiple_of(120)
                            && bg_cdr.retention_days() > 0
                            && let Some(store) = bg_cdr.store()
                        {
                            let cutoff = chrono::Utc::now()
                                - chrono::Duration::days(i64::from(bg_cdr.retention_days()));
                            if let Err(err) = store.prune_before(cutoff).await {
                                warn!(error = %err, "CDR retention prune failed");
                            }
                        }
                    }
                }
            }
        });

        engine
    }

    /// Convenience opener for standalone deployments: initializes SQLite config & ledger,
    /// rotating fjall WAL (`MessageLog`), hourly Bloom-filtered `DlrStore`, replays any
    /// uncheckpointed billing events, and loads the initial [`GatewaySnapshot`].
    pub async fn open(
        data_dir: impl AsRef<Path>,
        config: EngineConfig,
    ) -> Result<Arc<Self>, GatewayError> {
        let dir = data_dir.as_ref();
        std::fs::create_dir_all(dir)
            .map_err(|e| GatewayError::Internal(format!("failed to create data dir: {e}")))?;

        let sqlite_path = dir.join("config.db");
        let pool = open_sqlite_pool(&sqlite_path)
            .await
            .map_err(|e| GatewayError::Internal(format!("failed to open sqlite: {e}")))?;

        let config_store = Arc::new(
            StandaloneConfigStore::from_pool(pool.clone())
                .await
                .map_err(|e| GatewayError::Internal(format!("failed to init config store: {e}")))?,
        );
        let cdr_store = if config.cdr.enabled && config.cdr.store_enabled {
            let store = StandaloneCdrStore::from_pool(pool.clone())
                .await
                .map_err(|e| GatewayError::Internal(format!("failed to init CDR store: {e}")))?;
            Some(AnyCdrStore::standalone(Arc::new(store)))
        } else {
            None
        };
        let ledger = Arc::new(
            StandaloneLedger::from_pool(pool)
                .await
                .map_err(|e| GatewayError::Internal(format!("failed to init ledger: {e}")))?,
        );

        let wal_path = dir.join("wal");
        let watermarks = ledger.user_checkpoint_watermarks();
        let (message_log, recovery) = StandaloneMessageLog::open_with_watermarks(
            &wal_path,
            WalConfig::default(),
            ledger.checkpoint_wal_seq(),
            &watermarks,
        )
        .map_err(|e| GatewayError::Internal(format!("failed to open WAL: {e}")))?;
        let message_log = Arc::new(message_log);

        if !recovery.uncheckpointed_early_charges.is_empty() {
            let early_replayed = ledger
                .replay_early_charges(&recovery.uncheckpointed_early_charges)
                .await
                .map_err(|e| {
                    GatewayError::Internal(format!("failed to replay early charges: {e}"))
                })?;
            info!(early_replayed, "replayed uncheckpointed WAL early charges");
        }

        if !recovery.uncheckpointed_billing.is_empty() {
            let replayed = ledger
                .replay_billing_events(&recovery.uncheckpointed_billing)
                .await
                .map_err(|e| {
                    GatewayError::Internal(format!("failed to replay billing events: {e}"))
                })?;
            info!(replayed, "replayed uncheckpointed WAL billing events");
        }

        let dlr_path = dir.join("dlr");
        let dlr_store = Arc::new(
            StandaloneDlrStore::open(&dlr_path, DlrConfig::default())
                .map_err(|e| GatewayError::Internal(format!("failed to open DLR store: {e}")))?,
        );

        let cdr = Arc::new(CdrPipeline::new(config.cdr.clone(), cdr_store, None));
        let engine = Self::new_with_backends_and_cdr(
            config,
            AnyMessageLog::standalone(message_log),
            AnyDlrStore::standalone(dlr_store),
            AnyLedger::standalone(ledger),
            AnyConfigStore::standalone(config_store),
            cdr,
        );
        engine.reload_snapshot().await?;
        Ok(engine)
    }

    /// Opens an active-active Cluster Mode [`GatewayEngine`] backed by NATS JetStream and
    /// PostgreSQL, attaching [`ConnectorLeaseController`], [`ClusterEsmeRouter`],
    /// [`ClusterMoReassembler`], live NATS config change broadcasts, and periodic PostgreSQL
    /// credit lease renewal/reaping.
    pub async fn open_cluster(
        cluster_cfg: smsg_store::ClusterStoreConfig,
        config: EngineConfig,
    ) -> Result<Arc<Self>, GatewayError> {
        Self::open_cluster_with_nats(cluster_cfg, &NatsClientConfig::default(), config).await
    }

    /// Opens an active-active Cluster Mode [`GatewayEngine`] with explicit NATS authentication
    /// and TLS settings.
    pub async fn open_cluster_with_nats(
        cluster_cfg: smsg_store::ClusterStoreConfig,
        nats_cfg: &NatsClientConfig,
        config: EngineConfig,
    ) -> Result<Arc<Self>, GatewayError> {
        let stores = smsg_store::connect_cluster_stores_with_nats(&cluster_cfg, nats_cfg)
            .await
            .map_err(|e| {
                GatewayError::Internal(format!("failed to connect cluster stores: {e}"))
            })?;

        let message_log = AnyMessageLog::cluster(stores.message_log);
        let dlr_store = AnyDlrStore::cluster(stores.dlr_store);
        let ledger = AnyLedger::cluster(stores.ledger.clone());
        let config_store = AnyConfigStore::cluster(stores.config_store.clone());

        let snapshots = Arc::new(SnapshotStore::default());
        let auth_cache = Arc::new(AuthCache::default());
        let smpp_registry = Arc::new(SmppServerRegistry::new());
        let smpp_stats = Arc::new(SmppServerStats::new());
        let http_stats = Arc::new(HttpApiStats::default());
        let audit = Arc::new(AuditLogger::new(config.audit_log_path.as_deref()));
        let cdr_store = if config.cdr.enabled && config.cdr.store_enabled {
            let store = ClusterCdrStore::new(stores.pg_pool.clone())
                .await
                .map_err(|e| {
                    GatewayError::Internal(format!("failed to init cluster CDR store: {e}"))
                })?;
            Some(AnyCdrStore::cluster(Arc::new(store)))
        } else {
            None
        };
        let cdr = Arc::new(CdrPipeline::new(
            config.cdr.clone(),
            cdr_store,
            Some(stores.nats.clone()),
        ));
        let interceptor_client = Arc::new(InterceptorClient::try_new_with_signing(
            config.allow_private_webhooks,
            config.allowed_webhook_cidrs.clone(),
            config.webhook_signing_secret.clone(),
        )?);
        let mo_reassembler = Arc::new(MoReassembler::default());
        let rate_limiters = Arc::new(UserRateLimiters::default());
        let cancel = CancellationToken::new();

        let connectors = Arc::new(ConnectorManager::new(
            snapshots.clone(),
            message_log.clone(),
            dlr_store.clone(),
            ledger.clone(),
            smpp_registry.clone(),
            interceptor_client.clone(),
            mo_reassembler.clone(),
            cdr.clone(),
            config.clone(),
        ));

        let esme_router = ClusterEsmeRouter::new_with_node_id(
            stores.jetstream.clone(),
            cluster_cfg.node_id.clone(),
            cluster_cfg.stream_replicas,
            cluster_cfg.lease_ttl_secs,
            snapshots.clone(),
            smpp_registry.clone(),
            cancel.clone(),
        )
        .await?;

        let cluster_mo_reassembler =
            ClusterMoReassembler::new(stores.jetstream.clone(), cluster_cfg.stream_replicas)
                .await?;

        let lease_controller = ConnectorLeaseController::new(
            stores.jetstream.clone(),
            cluster_cfg.clone(),
            snapshots.clone(),
            connectors.clone(),
            cancel.clone(),
        )
        .await?;

        connectors.set_cluster_esme_router(esme_router.clone());
        connectors.set_cluster_mo_reassembler(cluster_mo_reassembler);
        {
            let lc_ref = lease_controller.clone();
            connectors
                .set_cluster_bound_checker(Arc::new(move |cid| lc_ref.is_cid_submittable(cid)));
        }

        let engine = Arc::new(Self {
            config,
            snapshots,
            message_log,
            dlr_store,
            ledger,
            config_store,
            auth_cache,
            connectors,
            smpp_registry,
            smpp_stats,
            http_stats,
            audit,
            cdr,
            interceptor_client,
            mo_reassembler,
            cluster_mode: true,
            lease_controller: Some(lease_controller.clone()),
            cluster_esme_router: Some(esme_router.clone()),
            nats_client: Some(stores.nats.clone()),
            reload_lock: AsyncMutex::new(()),
            rate_limiters,
            cancel,
        });

        // Load initial snapshot before starting connector lease acquisition.
        engine.reload_snapshot().await?;

        lease_controller.start();
        esme_router.start();

        // Spawn NATS config-change subscriber (+ resilient 500 ms PostgreSQL version poll fallback).
        // If NATS pub/sub closes, PostgreSQL polling continues uninterrupted and periodically
        // re-subscribes so cluster config reloads never stall.
        let mut config_sub = match stores.config_store.subscribe_changes().await {
            Ok(sub) => Some(sub),
            Err(err) => {
                warn!(error = %err, "initial subscribe_changes failed; running with PostgreSQL poll fallback");
                None
            }
        };
        let cfg_store_bg = stores.config_store.clone();
        let mut last_cfg_version = cfg_store_bg.current_version().await.unwrap_or(0);
        let cfg_engine = Arc::downgrade(&engine);
        let cfg_cancel = engine.cancel.clone();
        tokio::spawn(async move {
            let mut poll = tokio::time::interval(Duration::from_millis(500));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate first tick so we start polling 500 ms later.
            poll.tick().await;
            let mut poll_ticks: u64 = 0;
            loop {
                tokio::select! {
                    _ = cfg_cancel.cancelled() => break,
                    maybe_msg = async {
                        config_sub.as_mut().expect("guarded by is_some").next().await
                    }, if config_sub.is_some() => {
                        let Some(_msg) = maybe_msg else {
                            warn!("NATS config change subscription closed; continuing with PostgreSQL version poll fallback");
                            config_sub = None;
                            continue;
                        };
                        let Some(engine) = cfg_engine.upgrade() else {
                            break;
                        };
                        if let Ok(v) = cfg_store_bg.current_version().await {
                            last_cfg_version = last_cfg_version.max(v);
                        }
                        if let Err(err) = engine.reload_snapshot().await {
                            warn!(error = %err, "failed to reload snapshot on cluster config change");
                        }
                    }
                    _ = poll.tick() => {
                        poll_ticks = poll_ticks.wrapping_add(1);
                        let Some(engine) = cfg_engine.upgrade() else {
                            break;
                        };
                        if config_sub.is_none()
                            && poll_ticks.is_multiple_of(10)
                            && let Ok(sub) = cfg_store_bg.subscribe_changes().await
                        {
                            info!("re-established NATS config change subscription");
                            config_sub = Some(sub);
                        }
                        if let Ok(v) = cfg_store_bg.current_version().await
                            && v > last_cfg_version
                        {
                            last_cfg_version = v;
                            if let Err(err) = engine.reload_snapshot().await {
                                warn!(error = %err, "failed to reload snapshot on cluster version poll");
                            }
                        }
                    }
                }
            }
        });

        // Spawn periodic ClusterLedger credit lease renewal and expired lease reaper.
        let ledger_bg = stores.ledger.clone();
        let ledger_cancel = engine.cancel.clone();
        let renew_secs = cluster_cfg.lease_renew_secs.max(1);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(renew_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ledger_cancel.cancelled() => break,
                    _ = interval.tick() => {
                        if let Err(err) = ledger_bg.flush_and_renew_leases().await {
                            warn!(error = %err, "ClusterLedger::flush_and_renew_leases failed");
                        }
                        if let Err(err) = ledger_bg.reap_expired_leases().await {
                            warn!(error = %err, "ClusterLedger::reap_expired_leases failed");
                        }
                    }
                }
            }
        });

        // Spawn lightweight MO reassembly TTL, CDR retention, & settled_bills pruning housekeeping.
        let bg_cancel = engine.cancel.clone();
        let bg_reassembler = engine.mo_reassembler.clone();
        let bg_cdr = engine.cdr.clone();
        let bg_ledger_prune = stores.ledger.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut ticks: u64 = 0;
            loop {
                tokio::select! {
                    _ = bg_cancel.cancelled() => break,
                    _ = interval.tick() => {
                        ticks = ticks.wrapping_add(1);
                        let _ = bg_reassembler.evict_expired();
                        if (ticks == 1 || ticks.is_multiple_of(120))
                            && let Err(err) = bg_ledger_prune.prune_settled_bills().await
                        {
                            warn!(error = %err, "cluster settled_bills retention prune failed");
                        }
                        if ticks.is_multiple_of(120)
                            && bg_cdr.retention_days() > 0
                            && let Some(store) = bg_cdr.store()
                        {
                            let cutoff = chrono::Utc::now()
                                - chrono::Duration::days(i64::from(bg_cdr.retention_days()));
                            if let Err(err) = store.prune_before(cutoff).await {
                                warn!(error = %err, "cluster CDR retention prune failed");
                            }
                        }
                    }
                }
            }
        });

        Ok(engine)
    }

    /// Rebuilds the immutable [`GatewaySnapshot`] from `config_store` (serialized via
    /// `reload_lock`), syncs user quotas with the ledger, swaps the snapshot atomically into
    /// [`SnapshotStore`], kicks active SMPP Server sessions on disable/delete/password-rotation/
    /// bind-revocation/IP-allowlist-tightening, unbans re-enabled users, and reconciles
    /// upstream SMPP client connector pools.
    pub async fn reload_snapshot(&self) -> Result<Arc<GatewaySnapshot>, GatewayError> {
        let _reload_guard = self.reload_lock.lock().await;

        let groups_vec = self
            .config_store
            .list_groups()
            .await
            .map_err(|e| GatewayError::Internal(format!("list_groups failed: {e}")))?;
        let users_vec = self
            .config_store
            .list_users()
            .await
            .map_err(|e| GatewayError::Internal(format!("list_users failed: {e}")))?;
        let smpp_vec = self
            .config_store
            .list_smpp_connectors()
            .await
            .map_err(|e| GatewayError::Internal(format!("list_smpp_connectors failed: {e}")))?;
        let http_vec = self
            .config_store
            .list_http_connectors()
            .await
            .map_err(|e| GatewayError::Internal(format!("list_http_connectors failed: {e}")))?;
        let mt_route_recs = self
            .config_store
            .list_mt_routes()
            .await
            .map_err(|e| GatewayError::Internal(format!("list_mt_routes failed: {e}")))?;
        let mo_route_recs = self
            .config_store
            .list_mo_routes()
            .await
            .map_err(|e| GatewayError::Internal(format!("list_mo_routes failed: {e}")))?;
        let mt_int_recs = self
            .config_store
            .list_interceptors(InterceptorDirection::Mt)
            .await
            .map_err(|e| GatewayError::Internal(format!("list_interceptors(mt) failed: {e}")))?;
        let mo_int_recs = self
            .config_store
            .list_interceptors(InterceptorDirection::Mo)
            .await
            .map_err(|e| GatewayError::Internal(format!("list_interceptors(mo) failed: {e}")))?;

        let groups: HashMap<_, _> = groups_vec.into_iter().map(|g| (g.gid.clone(), g)).collect();

        let mut users_by_uid = HashMap::with_capacity(users_vec.len());
        let mut users_by_username = HashMap::with_capacity(users_vec.len());
        let mut compiled_value_filters = HashMap::with_capacity(users_vec.len());

        for user in users_vec {
            let compiled = user.mt.value_filters.compile().map_err(|e| {
                GatewayError::Validation(format!(
                    "invalid value_filters regex for user '{}': {e}",
                    user.uid
                ))
            })?;
            if let Err(err) = self.ledger.sync_user(&user.uid, &user.mt.quotas).await {
                warn!(uid = %user.uid, error = %err, "failed to sync user in ledger");
            }
            compiled_value_filters.insert(user.uid.clone(), compiled);
            users_by_username.insert(user.username.clone(), user.uid.clone());
            users_by_uid.insert(user.uid.clone(), user);
        }

        let smpp_connectors: HashMap<_, _> =
            smpp_vec.into_iter().map(|c| (c.cid.clone(), c)).collect();
        let http_connectors: HashMap<_, _> =
            http_vec.into_iter().map(|c| (c.cid.clone(), c)).collect();

        let mt_routes_vec: Vec<MtRoute> = mt_route_recs
            .into_iter()
            .map(|r| {
                serde_json::from_str::<MtRoute>(&r.payload_json).map_err(|e| {
                    GatewayError::Internal(format!("invalid mt_route {} JSON: {e}", r.order))
                })
            })
            .collect::<Result<_, _>>()?;
        let mo_routes_vec: Vec<MoRoute> = mo_route_recs
            .into_iter()
            .map(|r| {
                serde_json::from_str::<MoRoute>(&r.payload_json).map_err(|e| {
                    GatewayError::Internal(format!("invalid mo_route {} JSON: {e}", r.order))
                })
            })
            .collect::<Result<_, _>>()?;
        let mt_int_vec: Vec<InterceptorRule> = mt_int_recs
            .into_iter()
            .map(|r| {
                serde_json::from_str::<InterceptorRule>(&r.payload_json).map_err(|e| {
                    GatewayError::Internal(format!("invalid mt_interceptor {} JSON: {e}", r.order))
                })
            })
            .collect::<Result<_, _>>()?;
        let mo_int_vec: Vec<InterceptorRule> = mo_int_recs
            .into_iter()
            .map(|r| {
                serde_json::from_str::<InterceptorRule>(&r.payload_json).map_err(|e| {
                    GatewayError::Internal(format!("invalid mo_interceptor {} JSON: {e}", r.order))
                })
            })
            .collect::<Result<_, _>>()?;

        let mt_routes = CompiledTable::compile(mt_routes_vec)
            .map_err(|e| GatewayError::Validation(format!("mt_routes compile error: {e}")))?;
        let mo_routes = CompiledTable::compile(mo_routes_vec)
            .map_err(|e| GatewayError::Validation(format!("mo_routes compile error: {e}")))?;
        let mt_interceptors = CompiledTable::compile(mt_int_vec)
            .map_err(|e| GatewayError::Validation(format!("mt_interceptors compile error: {e}")))?;
        let mo_interceptors = CompiledTable::compile(mo_int_vec)
            .map_err(|e| GatewayError::Validation(format!("mo_interceptors compile error: {e}")))?;

        let prev = self.snapshots.load_full();
        let next_version = match self.config_store.config_version().await {
            Ok(Some(cluster_ver)) => cluster_ver,
            Ok(None) => prev.version.saturating_add(1),
            Err(err) => {
                warn!(error = %err, "failed to query cluster config_version; falling back to local increment");
                prev.version.saturating_add(1)
            }
        };

        let next = Arc::new(GatewaySnapshot {
            version: next_version,
            groups,
            users_by_uid,
            users_by_username,
            compiled_value_filters,
            smpp_connectors,
            http_connectors,
            mt_routes,
            mo_routes,
            mt_interceptors,
            mo_interceptors,
        });

        let old = self.snapshots.swap(next.clone());

        // Clear any stale local ban on users that are enabled in the authoritative snapshot
        // (e.g. banned on Node A, then re-enabled via Node B).
        for (uid, new_user) in &next.users_by_uid {
            if new_user.enabled
                && next.is_group_enabled(&new_user.gid)
                && self.smpp_registry.is_banned(uid.as_str())
            {
                self.smpp_registry.unban_user(uid.as_str());
                info!(uid = %uid, username = %new_user.username, "cleared local SMPP ban for re-enabled user");
            }
        }

        // Kick active ESME sessions on delete, disable, password rotation (`auth_epoch` change),
        // `smpps.bind == false`, or `smpps.ip_allowlist` tightening.
        for (uid, old_user) in &old.users_by_uid {
            let revoke_reason: Option<&'static str> = match next.users_by_uid.get(uid) {
                None => Some("deleted"),
                Some(new_user) if !new_user.enabled || !next.is_group_enabled(&new_user.gid) => {
                    Some("disabled")
                }
                Some(new_user) if new_user.auth_epoch != old_user.auth_epoch => {
                    Some("auth_epoch_rotated")
                }
                Some(new_user) if !new_user.smpps.bind => Some("smpps_bind_revoked"),
                Some(new_user) => {
                    let allowlist_tightened = (old_user.smpps.ip_allowlist.is_empty()
                        && !new_user.smpps.ip_allowlist.is_empty())
                        || old_user
                            .smpps
                            .ip_allowlist
                            .iter()
                            .any(|cidr| !new_user.smpps.ip_allowlist.contains(cidr));
                    allowlist_tightened.then_some("ip_allowlist_revoked")
                }
            };

            if let Some(reason) = revoke_reason {
                let kicked = self.smpp_registry.unbind_user(uid.as_str(), false);
                if kicked > 0 {
                    info!(
                        uid = %uid,
                        username = %old_user.username,
                        kicked,
                        reason,
                        "unbound active ESME sessions"
                    );
                }
            }
        }

        // Reconcile upstream SMPP client connector pools (or trigger cluster lease reconcile).
        if let Some(ref lease_controller) = self.lease_controller {
            lease_controller.trigger_reconcile();
        } else {
            self.connectors.reconcile(&next).await;
        }

        Ok(next)
    }

    /// Returns the engine's shared SSRF-safe HTTP client (backed by [`SsrfSafeResolver`])
    /// for reuse by HTTP/REST batch callbacks and webhook callers.
    pub fn webhook_http_client(&self) -> &reqwest::Client {
        self.interceptor_client.http_client()
    }

    /// Authorizes an HTTP/gRPC bulk/batch submission by authenticating credentials and
    /// enforcing `user.mt.authorizations.http_bulk`.
    pub async fn authorize_http_bulk(
        &self,
        username: &str,
        password: &str,
        peer_ip: Option<IpAddr>,
    ) -> Result<Uid, GatewayError> {
        let ctx = self.ingress_ctx();
        ingress::execute_authorize_http_bulk(&ctx, username, password, peer_ip).await
    }

    /// Evaluates deep dependency readiness for `/readyz` probes (shutdown state, config store
    /// connectivity, and NATS connection state in cluster mode).
    pub async fn readiness_check(&self) -> Result<(), String> {
        if self.cancel.is_cancelled() {
            return Err("engine is shutting down".to_owned());
        }
        if let Some(ref nats) = self.nats_client {
            let state = nats.connection_state();
            if state != async_nats::connection::State::Connected {
                return Err(format!("NATS not connected (state={state:?})"));
            }
        }
        self.config_store
            .list_groups()
            .await
            .map_err(|e| format!("config store unhealthy: {e}"))?;
        Ok(())
    }

    /// Executes the 9-step Jasmin-compatible MT submission pipeline.
    pub async fn submit_mt(
        &self,
        source: MtSource,
        req: MtSubmitRequest,
    ) -> Result<MtSubmitResult, GatewayError> {
        let ctx = self.ingress_ctx();
        ingress::execute_submit_mt(&ctx, source, req).await
    }

    /// Evaluates `/rate` (runs MT interceptor with `"mode": "rate_check"`, does not charge or enqueue).
    pub async fn check_rate(&self, req: MtSubmitRequest) -> Result<RateCheckResult, GatewayError> {
        let ctx = self.ingress_ctx();
        ingress::execute_check_rate(&ctx, req).await
    }

    /// Evaluates `/balance` (checks `http_balance` auth and returns live user quotas).
    pub async fn get_balance(
        &self,
        username: &str,
        password: &str,
        peer_ip: Option<IpAddr>,
    ) -> Result<BalanceResult, GatewayError> {
        let ctx = self.ingress_ctx();
        ingress::execute_get_balance(&ctx, username, password, peer_ip).await
    }

    /// Creates an [`EngineSmppServerHandler`] wired to this engine.
    pub fn smpp_handler(self: &Arc<Self>) -> Arc<EngineSmppServerHandler> {
        Arc::new(EngineSmppServerHandler::new(self.clone()))
    }

    /// Gracefully stops background workers, drains in-flight submits/DLRs/MOs, unbinds
    /// upstream SMPP connectors, checkpoints dirty ledger quotas consistently, and flushes/shuts
    /// down the WAL.
    pub async fn shutdown(&self) {
        if let Some(ref lease_controller) = self.lease_controller {
            lease_controller.release_all_leases().await;
        }
        if let Some(ref esme_router) = self.cluster_esme_router {
            esme_router.shutdown().await;
        }
        self.cancel.cancel();
        self.connectors.shutdown_all().await;
        self.cdr.shutdown().await;
        if let Err(err) = checkpoint_ledger_consistent(&self.ledger, &self.message_log).await {
            warn!(error = %err, "failed to checkpoint ledger on shutdown");
        }
        if let Err(err) = self.ledger.release_all_leases().await {
            warn!(error = %err, "failed to release cluster credit leases on shutdown");
        }
        if let Err(err) = self.message_log.shutdown().await {
            warn!(error = %err, "failed to cleanly shut down message log");
        }
    }

    fn ingress_ctx(&self) -> ingress::IngressContext<'_> {
        ingress::IngressContext {
            config: &self.config,
            snapshots: &self.snapshots,
            message_log: &self.message_log,
            ledger: &self.ledger,
            config_store: &self.config_store,
            auth_cache: &self.auth_cache,
            connectors: &self.connectors,
            interceptor_client: &self.interceptor_client,
            rate_limiters: &self.rate_limiters,
            cdr: &self.cdr,
        }
    }
}

impl Drop for GatewayEngine {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.connectors.abort_all_sync();
    }
}

async fn checkpoint_ledger_consistent(
    ledger: &AnyLedger,
    log: &AnyMessageLog,
) -> Result<(), smsg_store::StoreError> {
    match ledger {
        AnyLedger::Standalone(sl) => {
            let target_seq = sl.checkpoint_consistent(|| log.last_wal_seq()).await?;
            log.advance_checkpoint(target_seq);
            Ok(())
        }
        AnyLedger::Cluster(cl) => cl.flush_and_renew_leases().await,
    }
}
