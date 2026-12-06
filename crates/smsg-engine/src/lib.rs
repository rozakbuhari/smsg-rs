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
pub use cluster_ha::{ClusterEsmeRouter, ConnectorLeaseController};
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
    TRACEPARENT_HEADER, WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER, build_ssrf_safe_client,
    is_ip_blocked, normalize_ip, sign_webhook_payload, validate_webhook_url,
    verify_webhook_signature,
};
pub use smpp_handler::EngineSmppServerHandler;
pub use throwers::{
    DLR_THROWER_USER_AGENT, HttpDlrPayload, HttpMoPayload, JASMIN_ACK_BODY, MO_THROWER_USER_AGENT,
    throw_http_dlr, throw_http_mo,
};

use futures_util::StreamExt;
use smsg_core::{AuthCache, GatewayError};
use smsg_router::{
    CompiledTable, GatewaySnapshot, InterceptorRule, MoRoute, MtRoute, SnapshotStore,
};
use smsg_smpp::{SmppServerRegistry, SmppServerStats};
use smsg_sms::MoReassembler;
use smsg_store::{
    AnyCdrStore, AnyConfigStore, AnyDlrStore, AnyLedger, AnyMessageLog, CdrStore, ChargeSpec,
    ClusterCdrStore, ConfigStore, DlrConfig, DlrStore, InterceptorDirection, Ledger,
    StandaloneCdrStore, StandaloneConfigStore, StandaloneDlrStore, StandaloneLedger,
    StandaloneMessageLog, WalConfig, open_sqlite_pool,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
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
            rate_limiters,
            cancel,
        });

        // Spawn lightweight background housekeeping (MO reassembly TTL, DLR hourly eviction,
        // ledger checkpointing, and optional CDR retention pruning).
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
                        let wal_seq = bg_log.last_wal_seq();
                        if wal_seq > bg_ledger.checkpoint_wal_seq()
                            && bg_ledger.checkpoint(wal_seq).await.is_ok()
                        {
                            bg_log.advance_checkpoint(wal_seq);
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
        let (message_log, recovery) = StandaloneMessageLog::open(
            &wal_path,
            WalConfig::default(),
            ledger.checkpoint_wal_seq(),
        )
        .map_err(|e| GatewayError::Internal(format!("failed to open WAL: {e}")))?;
        let message_log = Arc::new(message_log);

        if !recovery.uncheckpointed_early_charges.is_empty() {
            let mut early_replayed = 0usize;
            for (_, charge) in &recovery.uncheckpointed_early_charges {
                let spec = ChargeSpec {
                    required_balance: charge.early,
                    early_charge: charge.early,
                    late_charge: charge.late,
                    sms_count: u64::from(charge.parts),
                    parts: charge.parts,
                };
                match ledger.charge_slow(&charge.uid, &spec).await {
                    Ok(Ok(_)) => early_replayed += 1,
                    Ok(Err(err)) => {
                        warn!(uid = %charge.uid, error = %err, "failed to replay early charge");
                    }
                    Err(err) => {
                        return Err(GatewayError::Internal(format!(
                            "failed to replay early charge: {err}"
                        )));
                    }
                }
            }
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
    /// PostgreSQL, attaching [`ConnectorLeaseController`], [`ClusterEsmeRouter`], live NATS
    /// config change broadcasts, and periodic PostgreSQL credit lease renewal/reaping.
    pub async fn open_cluster(
        cluster_cfg: smsg_store::ClusterStoreConfig,
        config: EngineConfig,
    ) -> Result<Arc<Self>, GatewayError> {
        let stores = smsg_store::connect_cluster_stores(&cluster_cfg)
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

        let esme_router = ClusterEsmeRouter::new(
            stores.jetstream.clone(),
            cluster_cfg.stream_replicas,
            snapshots.clone(),
            smpp_registry.clone(),
            cancel.clone(),
        )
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
        {
            let lc_ref = lease_controller.clone();
            connectors.set_cluster_bound_checker(Arc::new(move |cid| lc_ref.is_cid_held(cid)));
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
            rate_limiters,
            cancel,
        });

        // Load initial snapshot before starting connector lease acquisition.
        engine.reload_snapshot().await?;

        lease_controller.start();
        esme_router.start();

        // Spawn NATS config-change subscriber (+ lightweight version poll fallback)
        // so remote mutations reload this node's snapshot promptly and self-heal if a
        // core NATS pub/sub notification is ever dropped during reconnect/startup.
        let mut config_sub =
            stores.config_store.subscribe_changes().await.map_err(|e| {
                GatewayError::Internal(format!("subscribe config changes failed: {e}"))
            })?;
        let cfg_store_bg = stores.config_store.clone();
        let mut last_cfg_version = cfg_store_bg.current_version().await.unwrap_or(0);
        let cfg_engine = Arc::downgrade(&engine);
        let cfg_cancel = engine.cancel.clone();
        tokio::spawn(async move {
            let mut poll = tokio::time::interval(Duration::from_millis(500));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate first tick so we start polling 500 ms later.
            poll.tick().await;
            loop {
                tokio::select! {
                    _ = cfg_cancel.cancelled() => break,
                    maybe_msg = config_sub.next() => {
                        let Some(_msg) = maybe_msg else {
                            break;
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
                        let Some(engine) = cfg_engine.upgrade() else {
                            break;
                        };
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

        // Spawn lightweight MO reassembly TTL & optional CDR retention housekeeping.
        let bg_cancel = engine.cancel.clone();
        let bg_reassembler = engine.mo_reassembler.clone();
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

    /// Rebuilds the immutable [`GatewaySnapshot`] from `StandaloneConfigStore`, swaps it
    /// atomically into [`SnapshotStore`], kicks any active SMPP Server sessions whose user
    /// or group was disabled/deleted, and reconciles upstream SMPP client connector pools.
    pub async fn reload_snapshot(&self) -> Result<Arc<GatewaySnapshot>, GatewayError> {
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
            if let Err(err) = self.ledger.ensure_user(&user.uid, &user.mt.quotas).await {
                warn!(uid = %user.uid, error = %err, "failed to ensure user in ledger");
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
        let next = Arc::new(GatewaySnapshot {
            version: prev.version.saturating_add(1),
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

        // Kick active ESME sessions for any user that was deleted, disabled, or whose group was disabled.
        for (uid, old_user) in &old.users_by_uid {
            let still_active = next
                .users_by_uid
                .get(uid)
                .is_some_and(|u| u.enabled && next.is_group_enabled(&u.gid));
            if !still_active {
                let kicked = self.smpp_registry.unbind_user(uid.as_str(), false);
                if kicked > 0 {
                    info!(
                        uid = %uid,
                        username = %old_user.username,
                        kicked,
                        "unbound active ESME sessions for disabled/deleted user or group"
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

    /// Gracefully stops background workers, unbinds upstream SMPP connectors,
    /// checkpoints dirty ledger quotas to SQLite, and flushes/shuts down the WAL.
    pub async fn shutdown(&self) {
        if let Some(ref lease_controller) = self.lease_controller {
            lease_controller.release_all_leases().await;
        }
        self.cancel.cancel();
        self.connectors.shutdown_all().await;
        self.cdr.shutdown().await;
        let wal_seq = self.message_log.last_wal_seq();
        if let Err(err) = self.ledger.checkpoint(wal_seq).await {
            warn!(error = %err, "failed to checkpoint ledger on shutdown");
        } else {
            self.message_log.advance_checkpoint(wal_seq);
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
