use crate::api_keys::{ApiKeyTouchDebouncer, authenticate_api_key_with_stores};
use crate::cdr::{CdrEvent, CdrEventKind, CdrPipeline};
use crate::config::EngineConfig;
use crate::egress::ConnectorManager;
use crate::idempotency::{IdempotencyCache, validate_idempotency_key};
use crate::interceptor::{
    InterceptOutcome, InterceptorClient, InterceptorMode, InterceptorUserQuotas,
};
use crate::metrics::GatewayTelemetry;
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use compact_str::CompactString;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use parking_lot::RwLock;
use smallvec::SmallVec;
use smsg_core::{
    AuthCache, CustomTlv, DlrLevel, GatewayError, HttpMethod, Money, MtQuotas, PasswordHash,
    PduParamLocks, RoutableMt, TraceContext, Uid, User, normalize_wire_address,
    resolve_address_ton_npi, validate_smpp_address,
};
use smsg_router::{
    FilterContext, GatewaySnapshot, SnapshotStore, calculate_bill, eval_filter, select_mt_connector,
};
use smsg_smpp::{SmppTime, Tlv, validate_tlvs};
use smsg_sms::{SmsSegment, decode_text, encode_text, split_sms, validate_data_coding};
use smsg_store::{
    AnyConfigStore, AnyLedger, AnyMessageLog, ChargeReservation, ChargeSpec, ConfigStore,
    DlrOrigin, FastCharge, IngressEnvelope, Ledger, MessageLog, MtPart,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{Instrument, debug, info_span, warn};
use uuid::Uuid;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// Origin protocol of an MT submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MtSource {
    Http,
    Smpps,
}

/// Unified MT submission request used by both HTTP (`/send`, `/rate`) and SMPP Server
/// (`submit_sm`, `data_sm`).
#[derive(Debug, Default, Clone)]
pub struct MtSubmitRequest {
    pub username: CompactString,
    pub password: Option<CompactString>,
    /// Pre-authenticated `Uid` set by SMPP Server sessions (skips password check,
    /// still validates live `user.enabled && group.enabled`).
    pub authenticated_uid: Option<Uid>,
    pub peer_ip: Option<IpAddr>,
    pub source_addr: Option<CompactString>,
    pub destination_addr: CompactString,
    pub content: Option<String>,
    pub hex_content: Option<String>,
    /// Raw encoded bytes for SMPP Server pass-through.
    pub raw_short_message: Option<Bytes>,
    pub coding: Option<u8>,
    pub esm_class: Option<u8>,
    pub priority: Option<u8>,
    pub validity_period: Option<CompactString>,
    pub schedule_delivery_time: Option<CompactString>,
    pub protocol_id: Option<u8>,
    pub replace_if_present_flag: Option<u8>,
    pub sm_default_msg_id: Option<u8>,
    pub service_type: Option<CompactString>,
    pub source_addr_ton: Option<u8>,
    pub source_addr_npi: Option<u8>,
    pub dest_addr_ton: Option<u8>,
    pub dest_addr_npi: Option<u8>,
    pub dlr: Option<bool>,
    pub dlr_url: Option<String>,
    pub dlr_level: Option<u8>,
    pub dlr_method: Option<HttpMethod>,
    pub registered_delivery: Option<u8>,
    pub tags: SmallVec<[CompactString; 4]>,
    pub custom_tlvs: SmallVec<[CustomTlv; 4]>,
    pub sar_ref: Option<u16>,
    /// Optional incoming W3C `traceparent` header value for distributed tracing.
    pub traceparent: Option<String>,
    /// Optional caller correlation ID (e.g., campaign_id or gRPC `client_ref`).
    pub client_ref: Option<CompactString>,
    /// Optional fine-grained source connector label (`http`|`rest`|`v2`|`grpc`|`smpps`).
    pub source_connector: Option<CompactString>,
    /// Optional client-supplied idempotency key (1..=128 printable ASCII chars) to deduplicate
    /// retries without double-billing or sending duplicate SMS messages.
    pub idempotency_key: Option<CompactString>,
    /// Optional revocable Bearer API key (`smsg_live_...`) used instead of username/password.
    pub api_key: Option<CompactString>,
}

/// Successful MT submission result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtSubmitResult {
    pub msg_id: Uuid,
    pub parts: usize,
    pub unit_rate: Money,
    /// Unit rate per segment in micro-units (1e-6 currency units), mirroring `unit_rate.micros()`.
    pub unit_rate_micros: i64,
    pub short_circuit: bool,
    pub custom_message_id: Option<CompactString>,
    /// W3C `traceparent` propagated for this submission.
    pub traceparent: Option<String>,
    /// `true` when this result was replayed from the idempotency deduplication cache.
    pub idempotency_replayed: bool,
}

/// Result of a `/rate` check (no balance charged, no message enqueued).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateCheckResult {
    pub unit_rate: Money,
    pub submit_sm_count: usize,
}

/// Result of a `/balance` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalanceResult {
    pub balance: Option<Money>,
    pub sms_count: Option<u64>,
}

/// Atomic counters for the HTTP API surface (`/send`, `/rate`, `/balance`, `/metrics`).
#[derive(Debug, Default)]
pub struct HttpApiStats {
    pub request_count: AtomicU64,
    pub send_count: AtomicU64,
    pub send_success_count: AtomicU64,
    pub send_error_count: AtomicU64,
    pub rate_count: AtomicU64,
    pub balance_count: AtomicU64,
    pub auth_error_count: AtomicU64,
    pub throughput_error_count: AtomicU64,
    pub route_error_count: AtomicU64,
    pub server_error_count: AtomicU64,
}

type RateLimiterEntry = (u64, Arc<DirectRateLimiter>);
type RateLimiterMap = HashMap<(Uid, MtSource), RateLimiterEntry>;

/// Per-user GCRA (`governor`) throughput rate limiters, shared across all binds/requests
/// of a given `(Uid, MtSource)`.
#[derive(Default)]
pub struct UserRateLimiters {
    limiters: RwLock<RateLimiterMap>,
}

impl UserRateLimiters {
    pub fn check(&self, uid: &Uid, source: MtSource, tps: f64) -> Result<(), GatewayError> {
        self.check_n(uid, source, tps, 1)
    }

    /// Charges `n` segments against the user's GCRA throughput limiter (`jookies/jasmin#708`).
    pub fn check_n(
        &self,
        uid: &Uid,
        source: MtSource,
        tps: f64,
        n: u32,
    ) -> Result<(), GatewayError> {
        if n == 0 || tps <= 0.0 || !tps.is_finite() {
            return Ok(());
        }
        let bits = tps.to_bits();
        let key = (uid.clone(), source);

        let limiter = {
            let guard = self.limiters.read();
            guard
                .get(&key)
                .filter(|(cached_bits, _)| *cached_bits == bits)
                .map(|(_, l)| l.clone())
        };

        let limiter = match limiter {
            Some(l) => l,
            None => {
                let Some(new_lim) = build_gcra_limiter(tps) else {
                    return Ok(());
                };
                let arc = Arc::new(new_lim);
                self.limiters.write().insert(key, (bits, arc.clone()));
                arc
            }
        };

        if n == 1 {
            limiter
                .check()
                .map_err(|_| GatewayError::ThroughputExceeded)
        } else {
            let nz = NonZeroU32::new(n).expect("n > 1 is non-zero");
            match limiter.check_n(nz) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) | Err(_) => Err(GatewayError::ThroughputExceeded),
            }
        }
    }
}

fn build_gcra_limiter(tps: f64) -> Option<DirectRateLimiter> {
    if tps <= 0.0 || !tps.is_finite() {
        return None;
    }
    let period_nanos = (1_000_000_000.0 / tps).max(1.0) as u64;
    let burst = (tps.ceil() as u32).max(1);
    let quota = Quota::with_period(Duration::from_nanos(period_nanos))?
        .allow_burst(NonZeroU32::new(burst)?);
    Some(RateLimiter::direct(quota))
}

static SAR_REF_SEQ: AtomicU16 = AtomicU16::new(0);

/// Returns the next concatenation reference number, guaranteeing that the low byte
/// (used by 8-bit UDH concat `05 00 03`) is ALWAYS in `1..=255` (never `0x00`) and
/// the full 16-bit value is never `0x0000`.
pub(crate) fn next_sar_ref() -> u16 {
    let seq = SAR_REF_SEQ.fetch_add(1, Ordering::Relaxed);
    let hi = (seq / 255) & 0xFF;
    let lo = (seq % 255) + 1;
    (hi << 8) | lo
}

/// Context bundle passed into the 9-step MT ingress pipeline.
pub(crate) struct IngressContext<'a> {
    pub config: &'a EngineConfig,
    pub snapshots: &'a Arc<SnapshotStore>,
    pub message_log: &'a Arc<AnyMessageLog>,
    pub ledger: &'a Arc<AnyLedger>,
    pub config_store: &'a Arc<AnyConfigStore>,
    pub auth_cache: &'a Arc<AuthCache>,
    pub connectors: &'a Arc<ConnectorManager>,
    pub interceptor_client: &'a Arc<InterceptorClient>,
    pub rate_limiters: &'a Arc<UserRateLimiters>,
    pub cdr: &'a Arc<CdrPipeline>,
    pub idempotency_cache: &'a Arc<IdempotencyCache>,
    pub api_key_debouncer: &'a ApiKeyTouchDebouncer,
    pub telemetry: &'a Arc<GatewayTelemetry>,
}

/// Owned clone of [`IngressContext`] used when spawning cancellation-safe idempotent submissions.
struct OwnedIngressContext {
    config: EngineConfig,
    snapshots: Arc<SnapshotStore>,
    message_log: Arc<AnyMessageLog>,
    ledger: Arc<AnyLedger>,
    config_store: Arc<AnyConfigStore>,
    auth_cache: Arc<AuthCache>,
    connectors: Arc<ConnectorManager>,
    interceptor_client: Arc<InterceptorClient>,
    rate_limiters: Arc<UserRateLimiters>,
    cdr: Arc<CdrPipeline>,
    idempotency_cache: Arc<IdempotencyCache>,
    api_key_debouncer: ApiKeyTouchDebouncer,
    telemetry: Arc<GatewayTelemetry>,
}

impl OwnedIngressContext {
    fn from_ref(ctx: &IngressContext<'_>) -> Self {
        Self {
            config: ctx.config.clone(),
            snapshots: Arc::clone(ctx.snapshots),
            message_log: Arc::clone(ctx.message_log),
            ledger: Arc::clone(ctx.ledger),
            config_store: Arc::clone(ctx.config_store),
            auth_cache: Arc::clone(ctx.auth_cache),
            connectors: Arc::clone(ctx.connectors),
            interceptor_client: Arc::clone(ctx.interceptor_client),
            rate_limiters: Arc::clone(ctx.rate_limiters),
            cdr: Arc::clone(ctx.cdr),
            idempotency_cache: Arc::clone(ctx.idempotency_cache),
            api_key_debouncer: ctx.api_key_debouncer.clone(),
            telemetry: Arc::clone(ctx.telemetry),
        }
    }

    fn as_ref(&self) -> IngressContext<'_> {
        IngressContext {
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
            idempotency_cache: &self.idempotency_cache,
            api_key_debouncer: &self.api_key_debouncer,
            telemetry: &self.telemetry,
        }
    }
}

/// Computes a canonical 32-byte BLAKE3 fingerprint of a normalized MT submission request so
/// reusing an `idempotency_key` with different parameters is rejected with `409 Conflict`.
fn compute_idempotency_fingerprint(
    req: &MtSubmitRequest,
    norm: &NormalizedMt,
    source_addr: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let feed_str = |h: &mut blake3::Hasher, s: &str| {
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    let feed_opt_str = |h: &mut blake3::Hasher, opt: Option<&str>| match opt {
        Some(s) => {
            h.update(&[1]);
            feed_str(h, s);
        }
        None => {
            h.update(&[0]);
        }
    };
    let feed_opt_u8 = |h: &mut blake3::Hasher, opt: Option<u8>| match opt {
        Some(v) => {
            h.update(&[1, v]);
        }
        None => {
            h.update(&[0]);
        }
    };

    feed_str(&mut hasher, source_addr);
    feed_str(&mut hasher, req.destination_addr.as_str());
    hasher.update(&(norm.encoded_body.len() as u64).to_le_bytes());
    hasher.update(&norm.encoded_body);
    hasher.update(&[norm.coding, norm.priority, norm.registered_delivery]);
    feed_opt_u8(&mut hasher, req.esm_class);
    feed_opt_u8(&mut hasher, req.protocol_id);
    feed_opt_u8(&mut hasher, req.replace_if_present_flag);
    feed_opt_u8(&mut hasher, req.sm_default_msg_id);
    feed_opt_u8(&mut hasher, req.source_addr_ton);
    feed_opt_u8(&mut hasher, req.source_addr_npi);
    feed_opt_u8(&mut hasher, req.dest_addr_ton);
    feed_opt_u8(&mut hasher, req.dest_addr_npi);
    feed_opt_str(&mut hasher, req.validity_period.as_deref());
    feed_opt_str(&mut hasher, req.schedule_delivery_time.as_deref());
    feed_opt_str(&mut hasher, req.service_type.as_deref());
    hasher.update(&(req.tags.len() as u64).to_le_bytes());
    for tag in &req.tags {
        feed_str(&mut hasher, tag.as_str());
    }
    hasher.update(&(req.custom_tlvs.len() as u64).to_le_bytes());
    for tlv in &req.custom_tlvs {
        hasher.update(&tlv.tag.to_le_bytes());
        feed_str(&mut hasher, &format!("{:?}", tlv.value));
    }
    match &norm.http_dlr {
        Some((url, method, level)) => {
            hasher.update(&[1]);
            feed_str(&mut hasher, url.as_str());
            feed_str(&mut hasher, &format!("{method:?}"));
            feed_str(&mut hasher, &format!("{level:?}"));
        }
        None => {
            hasher.update(&[0]);
        }
    }
    *hasher.finalize().as_bytes()
}

/// Drop guard that automatically rolls back a reserved ledger charge on tokio if the enclosing
/// future is cancelled between `reserve_charge` and `append_ingress` completion.
pub(crate) struct ChargeReservationGuard {
    ledger: Arc<AnyLedger>,
    uid: Uid,
    reservation: Option<ChargeReservation>,
}

impl ChargeReservationGuard {
    pub(crate) fn new(
        ledger: Arc<AnyLedger>,
        uid: Uid,
        reservation: Option<ChargeReservation>,
    ) -> Self {
        Self {
            ledger,
            uid,
            reservation,
        }
    }

    pub(crate) fn token(&self) -> Option<smsg_store::ChargeToken> {
        self.reservation.as_ref().map(|r| r.token.clone())
    }

    pub(crate) fn take(&mut self) -> Option<ChargeReservation> {
        self.reservation.take()
    }

    pub(crate) fn disarm(&mut self) {
        self.reservation = None;
    }
}

impl Drop for ChargeReservationGuard {
    fn drop(&mut self) {
        if let Some(res) = self.reservation.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let ledger = Arc::clone(&self.ledger);
            let uid = self.uid.clone();
            handle.spawn(async move {
                if let Err(abort_err) = ledger.abort_charge(res).await {
                    warn!(
                        uid = %uid,
                        error = %abort_err,
                        "failed to abort ledger charge after ingress cancellation"
                    );
                }
            });
        }
    }
}

/// Executes the **9-step Jasmin-compatible MT submission pipeline**.
pub(crate) async fn execute_submit_mt(
    ctx: &IngressContext<'_>,
    source: MtSource,
    req: MtSubmitRequest,
) -> Result<MtSubmitResult, GatewayError> {
    let submit_start = Instant::now();
    let is_grpc = source == MtSource::Http && req.source_connector.as_deref() == Some("grpc");
    let trace_ctx = TraceContext::from_header_or_new(req.traceparent.as_deref());
    let traceparent = trace_ctx.to_traceparent();
    let trace_id = trace_ctx.trace_id_hex();
    let span = info_span!("ingress_submit", ?source, trace_id = %trace_id);

    let result = execute_submit_mt_inner(ctx, source, req, traceparent, trace_id)
        .instrument(span)
        .await;

    let elapsed = submit_start.elapsed();
    match source {
        MtSource::Smpps => ctx.telemetry.smpp_submit_latency.observe(elapsed),
        MtSource::Http if is_grpc => ctx.telemetry.grpc_submit_latency.observe(elapsed),
        MtSource::Http => ctx.telemetry.http_submit_latency.observe(elapsed),
    }

    result
}

async fn execute_submit_mt_inner(
    ctx: &IngressContext<'_>,
    source: MtSource,
    req: MtSubmitRequest,
    traceparent: String,
    trace_id: String,
) -> Result<MtSubmitResult, GatewayError> {
    debug!(trace_id = %trace_id, ?source, "processing MT submission");
    let snapshot = ctx.snapshots.load_full();

    // ── Step 1: Authenticate & verify user.enabled && group.enabled ──
    let user = authenticate_user(ctx, &snapshot, &req, Some("messages:write")).await?;

    // Validate optional idempotency key BEFORE any side-effecting steps.
    if let Some(ref idem_key) = req.idempotency_key {
        validate_idempotency_key(idem_key.as_str())?;
    }

    // ── Step 2: Normalize & encode ──
    let norm = normalize_and_encode(source, &req)?;

    // ── Step 3: Initial split ──
    let sar_ref = req.sar_ref.unwrap_or_else(next_sar_ref);
    let segments = initial_split(source, &req, &norm, sar_ref, ctx.config, user)?;

    // ── Step 4: Validate MtCredential authorizations & CompiledValueFilters + user defaults ──
    let source_addr = validate_credentials_and_filters(source, &req, &norm, user, &snapshot)?;

    // ── Step 4b: Single-flight idempotency deduplication (after auth & request validation) ──
    if let Some(idem_key) = req.idempotency_key.clone() {
        let uid = user.uid.clone();
        let fingerprint = compute_idempotency_fingerprint(&req, &norm, source_addr.as_str());
        let owned_ctx = OwnedIngressContext::from_ref(ctx);
        let snap_owned = Arc::clone(&snapshot);
        let user_owned = user.clone();
        let (entry, replayed) = ctx
            .idempotency_cache
            .get_or_try_execute(uid, idem_key, fingerprint, move || async move {
                let ctx_ref = owned_ctx.as_ref();
                execute_submit_mt_after_validation(
                    &ctx_ref,
                    &snap_owned,
                    &user_owned,
                    source,
                    req,
                    norm,
                    sar_ref,
                    segments,
                    source_addr,
                    traceparent,
                )
                .await
            })
            .await?;
        if replayed {
            ctx.telemetry
                .idempotency_hits_total
                .fetch_add(1, Ordering::Relaxed);
        }
        return Ok(entry.into_submit_result(replayed));
    }

    execute_submit_mt_after_validation(
        ctx,
        &snapshot,
        user,
        source,
        req,
        norm,
        sar_ref,
        segments,
        source_addr,
        traceparent,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_submit_mt_after_validation(
    ctx: &IngressContext<'_>,
    snapshot: &GatewaySnapshot,
    user: &User,
    source: MtSource,
    req: MtSubmitRequest,
    norm: NormalizedMt,
    sar_ref: u16,
    mut segments: Vec<SmsSegment>,
    source_addr: CompactString,
    traceparent: String,
) -> Result<MtSubmitResult, GatewayError> {
    // ── Step 5: Per-user GCRA throughput check (charged per SMS segment, jookies/jasmin#708) ──
    let quotas = ctx
        .ledger
        .get_quotas(&user.uid)
        .unwrap_or_else(|| user.mt.quotas.clone());
    let limit_tps = match source {
        MtSource::Http => quotas.http_throughput,
        MtSource::Smpps => quotas.smpps_throughput,
    };
    if let Some(tps) = limit_tps {
        let seg_count = segments.len().clamp(1, u32::MAX as usize) as u32;
        ctx.rate_limiters
            .check_n(&user.uid, source, tps, seg_count)?;
    }

    // ── Step 5b: Validate outbound webhook URL AFTER auth, authz, and rate-limiting ──
    if let Some((ref dlr_url, _, _)) = norm.http_dlr {
        crate::security::validate_webhook_url(
            dlr_url,
            ctx.config.allow_private_webhooks,
            &ctx.config.allowed_webhook_cidrs,
        )
        .await?;
    }

    // ── Step 6: Optional MT Webhook Interceptor ──
    let now = Utc::now();
    let mut routable = RoutableMt {
        uid: user.uid.clone(),
        gid: user.gid.clone(),
        username: user.username.clone(),
        source_addr,
        destination_addr: req.destination_addr.clone(),
        short_message: norm.encoded_body.clone(),
        data_coding: norm.coding,
        esm_class: req.esm_class.unwrap_or(0),
        priority_flag: norm.priority,
        registered_delivery: norm.registered_delivery,
        validity_period: req.validity_period.clone(),
        schedule_delivery_time: req.schedule_delivery_time.clone(),
        protocol_id: req.protocol_id.unwrap_or(0),
        replace_if_present_flag: req.replace_if_present_flag.unwrap_or(0),
        sm_default_msg_id: req.sm_default_msg_id.unwrap_or(0),
        service_type: req.service_type.clone().unwrap_or_default(),
        source_addr_ton: req.source_addr_ton.unwrap_or(0),
        source_addr_npi: req.source_addr_npi.unwrap_or(0),
        dest_addr_ton: req.dest_addr_ton.unwrap_or(1),
        dest_addr_npi: req.dest_addr_npi.unwrap_or(1),
        tags: req.tags.clone(),
        custom_tlvs: req.custom_tlvs.clone(),
        locks: PduParamLocks::empty(),
        datetime: now,
    };

    let mut interceptor_mutated_body = false;
    if let Some(rule) = snapshot
        .mt_interceptors
        .resolve(&FilterContext::from_mt(&routable).with_quotas(&quotas))
    {
        match ctx
            .interceptor_client
            .intercept_mt_with_context(
                rule,
                InterceptorMode::Send,
                &mut routable,
                Some(InterceptorUserQuotas::from_mt_quotas(&quotas)),
                Some(segments.len()),
                Some(traceparent.as_str()),
            )
            .await?
        {
            InterceptOutcome::ShortCircuitOk { message_id } => {
                return Ok(MtSubmitResult {
                    msg_id: Uuid::now_v7(),
                    parts: segments.len(),
                    unit_rate: Money::ZERO,
                    unit_rate_micros: 0,
                    short_circuit: true,
                    custom_message_id: Some(message_id),
                    traceparent: Some(traceparent),
                    idempotency_replayed: false,
                });
            }
            InterceptOutcome::Continue {
                mutated_body_or_coding,
            } => {
                if mutated_body_or_coding {
                    interceptor_mutated_body = true;
                    segments = split_sms(
                        routable.short_message.clone(),
                        routable.data_coding,
                        ctx.config.long_content_split,
                        sar_ref,
                        routable.esm_class,
                        routable.registered_delivery,
                        ctx.config.long_content_max_parts,
                    );
                }
            }
        }
    }

    // ── Step 7: Route resolution (with lower-order fallthrough on unbound connectors,
    //    jookies/jasmin#1219) + apply connector defaults & request overrides skipping locked_params ──
    let route_ctx = FilterContext::from_mt(&routable).with_quotas(&quotas);
    let first_route = snapshot
        .mt_routes
        .resolve(&route_ctx)
        .ok_or(GatewayError::RouteNotFound)?;
    let (route, cid) = if let Some(cid) =
        select_mt_connector(first_route, |c| ctx.connectors.is_bound(c))
    {
        (first_route, cid)
    } else {
        let mut fallback = None;
        let mut past_first = false;
        for candidate in snapshot.mt_routes.routes() {
            if !past_first {
                if std::ptr::eq(candidate, first_route) {
                    past_first = true;
                }
                continue;
            }
            if candidate.filters.iter().all(|f| eval_filter(f, &route_ctx))
                && let Some(cid) = select_mt_connector(candidate, |c| ctx.connectors.is_bound(c))
            {
                fallback = Some((candidate, cid));
                break;
            }
        }
        fallback.ok_or(GatewayError::ConnectorNotFound)?
    };
    let conn_cfg = snapshot
        .smpp_connectors
        .get(&cid)
        .ok_or(GatewayError::ConnectorNotFound)?;

    // Apply connector default data_coding on HTTP requests when not explicitly specified or mutated by interceptor.
    if source == MtSource::Http
        && req.coding.is_none()
        && !interceptor_mutated_body
        && conn_cfg.data_coding != routable.data_coding
    {
        validate_data_coding(conn_cfg.data_coding)
            .map_err(|e| GatewayError::Validation(e.to_string()))?;
        routable.data_coding = conn_cfg.data_coding;
        if !interceptor_mutated_body
            && req.hex_content.is_none()
            && req.raw_short_message.is_none()
            && let Some(ref text) = req.content
        {
            routable.short_message = encode_text(text, conn_cfg.data_coding)
                .map_err(|e| GatewayError::InvalidContent(e.to_string()))?;
            segments = split_sms(
                routable.short_message.clone(),
                routable.data_coding,
                ctx.config.long_content_split,
                sar_ref,
                routable.esm_class,
                routable.registered_delivery,
                ctx.config.long_content_max_parts,
            );
            if segments.len() > 1 && !user.mt.authorizations.http_long_content {
                return Err(GatewayError::Authorization(
                    "Not allowed to send long content".into(),
                ));
            }
        }
    }

    apply_connector_defaults_and_overrides(
        &mut routable,
        conn_cfg,
        &req,
        source,
        interceptor_mutated_body,
    );

    // Validate final wire addresses (20-octet cap, NUL rejection, 11-septet GSM-7 TON=5) and C-strings.
    validate_final_routable_fields(&routable)?;

    // Convert integer-minute validity_period (e.g. "2880", "60") to 16-char SMPP relative time
    // before storing/transmitting (`jookies/jasmin#623`).
    routable.validity_period = normalize_validity_period(routable.validity_period)?;

    // Validate outbound custom TLVs against connector TLV rules (`conn_cfg.custom_tlvs`).
    if !conn_cfg.custom_tlvs.is_empty() {
        let mut wire_tlvs = Vec::with_capacity(routable.custom_tlvs.len());
        for custom in &routable.custom_tlvs {
            let wire = Tlv::from_custom(custom).map_err(|e| {
                GatewayError::Validation(format!("invalid custom TLV 0x{:04X}: {e}", custom.tag))
            })?;
            wire_tlvs.push(wire);
        }
        validate_tlvs(&wire_tlvs, &conn_cfg.custom_tlvs)
            .map_err(|e| GatewayError::Validation(format!("TLV validation failed: {e}")))?;
    }

    let parts_count = segments.len().max(1);
    let expires_at = compute_expires_at(routable.validity_period.as_deref(), now);

    // ── Step 8: Ledger charge ──
    let billing_enabled = match source {
        MtSource::Http => ctx.config.billing_http,
        MtSource::Smpps => ctx.config.billing_smpps,
    };
    let bill = calculate_bill(route.rate, &quotas, parts_count as u64, billing_enabled);
    let reservation = reserve_charge(ctx.ledger, &user.uid, &bill).await?;
    let mut charge_guard =
        ChargeReservationGuard::new(Arc::clone(ctx.ledger), user.uid.clone(), reservation);

    // ── Step 9: MessageLog::append_ingress (abort charge on Err!) ──
    let msg_id = Uuid::now_v7();
    let total_parts = parts_count as u8;
    let source_connector = req
        .source_connector
        .clone()
        .unwrap_or_else(|| match source {
            MtSource::Http => CompactString::const_new("http"),
            MtSource::Smpps => CompactString::const_new("smpps"),
        });
    let unit_rate_micros = if billing_enabled {
        route.rate.micros()
    } else {
        0
    };
    let total_charge_micros = if billing_enabled {
        route
            .rate
            .checked_mul_parts(parts_count as u64)
            .unwrap_or(Money::from_micros(i64::MAX))
            .micros()
    } else {
        0
    };
    let uid_str = CompactString::new(user.uid.as_str());
    let gid_str = CompactString::new(user.gid.as_str());
    let mut parts: SmallVec<[MtPart; 2]> = SmallVec::with_capacity(parts_count);

    for (idx, seg) in segments.into_iter().enumerate() {
        let part_no = (idx + 1) as u8;
        let esm_class = if source == MtSource::Http {
            // Preserve UDHI bit if split_sms set it on top of connector default esm_class.
            routable.esm_class | (seg.esm_class & smsg_sms::ESM_CLASS_UDHI)
        } else {
            seg.esm_class
        };
        parts.push(MtPart {
            parent_msg_id: msg_id,
            part_no,
            total_parts,
            cid: cid.clone(),
            priority: routable.priority_flag,
            source_addr: routable.source_addr.clone(),
            destination_addr: routable.destination_addr.clone(),
            short_message: seg.payload,
            data_coding: routable.data_coding,
            esm_class,
            registered_delivery: seg.registered_delivery,
            validity_period: routable.validity_period.clone(),
            schedule_delivery_time: routable.schedule_delivery_time.clone(),
            protocol_id: routable.protocol_id,
            replace_if_present_flag: routable.replace_if_present_flag,
            sm_default_msg_id: routable.sm_default_msg_id,
            service_type: routable.service_type.clone(),
            source_addr_ton: routable.source_addr_ton,
            source_addr_npi: routable.source_addr_npi,
            dest_addr_ton: routable.dest_addr_ton,
            dest_addr_npi: routable.dest_addr_npi,
            custom_tlvs: routable.custom_tlvs.clone(),
            sar_ref: seg.sar_ref,
            created_at: now,
            expires_at,
            traceparent: Some(traceparent.clone()),
            client_ref: req.client_ref.clone(),
            uid: Some(uid_str.clone()),
            gid: Some(gid_str.clone()),
            source_connector: Some(source_connector.clone()),
            unit_rate_micros,
            total_charge_micros,
            tags: routable.tags.clone(),
        });
    }

    let dlr_origin = match source {
        MtSource::Http => norm.http_dlr.map(|(url, method, level)| DlrOrigin::Http {
            url,
            method,
            level,
            connector: cid.clone(),
            traceparent: Some(traceparent.clone()),
        }),
        MtSource::Smpps => {
            if routable.registered_delivery != 0 {
                Some(DlrOrigin::Smpps {
                    system_id: user.username.clone(),
                    source_addr: routable.source_addr.clone(),
                    destination_addr: routable.destination_addr.clone(),
                    source_addr_ton: routable.source_addr_ton,
                    source_addr_npi: routable.source_addr_npi,
                    dest_addr_ton: routable.dest_addr_ton,
                    dest_addr_npi: routable.dest_addr_npi,
                    registered_delivery: routable.registered_delivery,
                    sub_date: now,
                })
            } else {
                None
            }
        }
    };

    let env = IngressEnvelope {
        parent_msg_id: msg_id,
        parts,
        charge: charge_guard.token(),
        dlr_origin,
    };

    let wal_start = Instant::now();
    let append_res = ctx.message_log.append_ingress(env).await;
    ctx.telemetry.wal_fsync_latency.observe(wal_start.elapsed());
    if let Err(err) = append_res {
        if let Some(res) = charge_guard.take()
            && let Err(abort_err) = ctx.ledger.abort_charge(res).await
        {
            warn!(uid = %user.uid, error = %abort_err, "failed to abort ledger charge after WAL error");
        }
        return Err(match err {
            smsg_store::StoreError::QueueFull { current, max } => {
                GatewayError::QueueFull(format!("current={current}, max={max}"))
            }
            other => GatewayError::Internal(format!("failed to persist MT message: {other}")),
        });
    }
    charge_guard.disarm();

    ctx.connectors.notify_egress(&cid);

    if ctx.cdr.is_enabled() {
        let log_privacy = conn_cfg.log_privacy || ctx.config.log_privacy;
        ctx.cdr.emit(CdrEvent {
            kind: CdrEventKind::Submitted,
            ts: now,
            msg_id,
            server_msgid: None,
            client_ref: req.client_ref,
            uid: Some(uid_str),
            gid: Some(gid_str),
            source_connector,
            routed_cid: Some(CompactString::new(cid.as_str())),
            source_addr: routable.source_addr,
            destination_addr: routable.destination_addr,
            parts: total_parts,
            unit_rate_micros,
            total_charge_micros,
            short_message: ctx
                .cdr
                .format_short_message(&routable.short_message, log_privacy),
            status: CompactString::const_new("SUBMITTED"),
            status_code: None,
            dlr_err: None,
            trials: 0,
            tags: routable.tags.into_vec(),
            custom_tlvs: Vec::new(),
        });
    }

    Ok(MtSubmitResult {
        msg_id,
        parts: parts_count,
        unit_rate: route.rate,
        unit_rate_micros: route.rate.micros(),
        short_circuit: false,
        custom_message_id: None,
        traceparent: Some(traceparent),
        idempotency_replayed: false,
    })
}

/// Evaluates `/rate` without charging balance or enqueuing to `MessageLog`.
/// Invokes matched MT interceptor with `mode = "rate_check"`.
pub(crate) async fn execute_check_rate(
    ctx: &IngressContext<'_>,
    req: MtSubmitRequest,
) -> Result<RateCheckResult, GatewayError> {
    let snapshot = ctx.snapshots.load_full();
    let user = authenticate_user(ctx, &snapshot, &req, Some("rate:read")).await?;
    if !user.mt.authorizations.http_rate {
        return Err(GatewayError::Authorization(
            "Not allowed to check rate".into(),
        ));
    }

    let norm = normalize_and_encode(MtSource::Http, &req)?;
    let sar_ref = req.sar_ref.unwrap_or_else(next_sar_ref);
    let mut segments = initial_split(MtSource::Http, &req, &norm, sar_ref, ctx.config, user)?;

    let source_addr = req
        .source_addr
        .as_ref()
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| user.mt.defaults.source_address.clone())
        .unwrap_or_default();

    let mut routable = RoutableMt {
        uid: user.uid.clone(),
        gid: user.gid.clone(),
        username: user.username.clone(),
        source_addr,
        destination_addr: req.destination_addr.clone(),
        short_message: norm.encoded_body.clone(),
        data_coding: norm.coding,
        esm_class: req.esm_class.unwrap_or(0),
        priority_flag: norm.priority,
        registered_delivery: norm.registered_delivery,
        validity_period: req.validity_period.clone(),
        schedule_delivery_time: req.schedule_delivery_time.clone(),
        protocol_id: req.protocol_id.unwrap_or(0),
        replace_if_present_flag: req.replace_if_present_flag.unwrap_or(0),
        sm_default_msg_id: req.sm_default_msg_id.unwrap_or(0),
        service_type: req.service_type.clone().unwrap_or_default(),
        source_addr_ton: req.source_addr_ton.unwrap_or(0),
        source_addr_npi: req.source_addr_npi.unwrap_or(0),
        dest_addr_ton: req.dest_addr_ton.unwrap_or(1),
        dest_addr_npi: req.dest_addr_npi.unwrap_or(1),
        tags: req.tags.clone(),
        custom_tlvs: req.custom_tlvs.clone(),
        locks: PduParamLocks::empty(),
        datetime: Utc::now(),
    };

    let quotas = ctx
        .ledger
        .get_quotas(&user.uid)
        .unwrap_or_else(|| user.mt.quotas.clone());

    if let Some(rule) = snapshot
        .mt_interceptors
        .resolve(&FilterContext::from_mt(&routable).with_quotas(&quotas))
    {
        match ctx
            .interceptor_client
            .intercept_mt_with_context(
                rule,
                InterceptorMode::RateCheck,
                &mut routable,
                Some(InterceptorUserQuotas::from_mt_quotas(&quotas)),
                Some(segments.len()),
                req.traceparent.as_deref(),
            )
            .await?
        {
            InterceptOutcome::ShortCircuitOk { .. } => {
                return Ok(RateCheckResult {
                    unit_rate: Money::ZERO,
                    submit_sm_count: segments.len(),
                });
            }
            InterceptOutcome::Continue {
                mutated_body_or_coding,
            } => {
                if mutated_body_or_coding {
                    segments = split_sms(
                        routable.short_message.clone(),
                        routable.data_coding,
                        ctx.config.long_content_split,
                        sar_ref,
                        routable.esm_class,
                        routable.registered_delivery,
                        ctx.config.long_content_max_parts,
                    );
                }
            }
        }
    }

    let route = snapshot
        .mt_routes
        .resolve(&FilterContext::from_mt(&routable).with_quotas(&quotas))
        .ok_or(GatewayError::RouteNotFound)?;

    Ok(RateCheckResult {
        unit_rate: route.rate,
        submit_sm_count: segments.len(),
    })
}

/// Evaluates `/balance`, checking `http_balance` authorization and returning live quotas.
pub(crate) async fn execute_get_balance(
    ctx: &IngressContext<'_>,
    username: &str,
    password: &str,
    peer_ip: Option<IpAddr>,
) -> Result<BalanceResult, GatewayError> {
    let req = MtSubmitRequest {
        username: CompactString::new(username),
        password: Some(CompactString::new(password)),
        peer_ip,
        ..Default::default()
    };
    execute_get_balance_req(ctx, &req).await
}

/// Evaluates `/balance` for a pre-authenticated `Uid`, Bearer API key, or username/password request.
pub(crate) async fn execute_get_balance_req(
    ctx: &IngressContext<'_>,
    req: &MtSubmitRequest,
) -> Result<BalanceResult, GatewayError> {
    let snapshot = ctx.snapshots.load_full();
    let user = authenticate_user(ctx, &snapshot, req, Some("balance:read")).await?;
    if !user.mt.authorizations.http_balance {
        return Err(GatewayError::Authorization(
            "Not allowed to check balance".into(),
        ));
    }
    let quotas = ctx
        .ledger
        .get_quotas(&user.uid)
        .unwrap_or_else(|| user.mt.quotas.clone());
    Ok(BalanceResult {
        balance: quotas.balance,
        sms_count: quotas.submit_sm_count,
    })
}

/// Authorizes an HTTP/gRPC bulk/batch submission by authenticating the user and verifying
/// `user.mt.authorizations.http_bulk`.
pub(crate) async fn execute_authorize_http_bulk(
    ctx: &IngressContext<'_>,
    username: &str,
    password: &str,
    peer_ip: Option<IpAddr>,
) -> Result<Uid, GatewayError> {
    let req = MtSubmitRequest {
        username: CompactString::new(username),
        password: Some(CompactString::new(password)),
        peer_ip,
        ..Default::default()
    };
    execute_authorize_http_bulk_req(ctx, &req).await
}

/// Authorizes a bulk/batch submission for a pre-authenticated `Uid`, Bearer API key, or credentials.
pub(crate) async fn execute_authorize_http_bulk_req(
    ctx: &IngressContext<'_>,
    req: &MtSubmitRequest,
) -> Result<Uid, GatewayError> {
    let snapshot = ctx.snapshots.load_full();
    let user = authenticate_user(ctx, &snapshot, req, Some("messages:write")).await?;
    if !user.mt.authorizations.http_bulk {
        return Err(GatewayError::Authorization(
            "Not allowed to send bulk messages".into(),
        ));
    }
    Ok(user.uid.clone())
}

async fn authenticate_user<'a>(
    ctx: &IngressContext<'_>,
    snapshot: &'a GatewaySnapshot,
    req: &MtSubmitRequest,
    required_api_key_scope: Option<&str>,
) -> Result<&'a User, GatewayError> {
    if let Some(ref uid) = req.authenticated_uid {
        let user = snapshot
            .users_by_uid
            .get(uid)
            .ok_or_else(|| GatewayError::Authentication(req.username.to_string()))?;
        let group_enabled = snapshot.is_group_enabled(&user.gid);
        if !user.enabled || !group_enabled {
            return Err(GatewayError::Authentication(user.username.to_string()));
        }
        return Ok(user);
    }

    if let Some(ref api_key) = req.api_key {
        let authed = authenticate_api_key_with_stores(
            ctx.config_store,
            ctx.snapshots,
            ctx.auth_cache,
            ctx.api_key_debouncer,
            ctx.telemetry,
            api_key.as_str(),
            required_api_key_scope,
            req.peer_ip,
        )
        .await?;
        let user = snapshot
            .users_by_uid
            .get(&authed.uid)
            .ok_or_else(|| GatewayError::Authentication(authed.uid.to_string()))?;
        let group_enabled = snapshot.is_group_enabled(&user.gid);
        if !user.enabled || !group_enabled {
            return Err(GatewayError::Authentication(user.username.to_string()));
        }
        return Ok(user);
    }

    if let Some(ip) = req.peer_ip
        && ctx.auth_cache.is_ip_blocked(ip)
    {
        ctx.telemetry
            .auth_ip_lockouts_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(GatewayError::Authentication(req.username.to_string()));
    }

    let Some(user) = snapshot.user_by_username(req.username.as_str()) else {
        if let Some(ip) = req.peer_ip
            && ctx.auth_cache.record_auth_failure(ip)
        {
            ctx.telemetry
                .auth_ip_lockouts_total
                .fetch_add(1, Ordering::Relaxed);
        }
        return Err(GatewayError::Authentication(req.username.to_string()));
    };
    let group_enabled = snapshot.is_group_enabled(&user.gid);
    let password = req.password.as_deref().unwrap_or("");

    let success = if let Some(hit) = ctx
        .auth_cache
        .try_verify_cached(user, group_enabled, password)
    {
        ctx.telemetry
            .auth_cache_hits_total
            .fetch_add(1, Ordering::Relaxed);
        hit
    } else {
        ctx.telemetry
            .auth_cache_misses_total
            .fetch_add(1, Ordering::Relaxed);
        let verified = ctx
            .auth_cache
            .verify(user, group_enabled, password, req.peer_ip)
            .await;
        match verified {
            Some(ok) => ok,
            None => {
                if let Some(ip) = req.peer_ip
                    && ctx.auth_cache.is_ip_blocked(ip)
                {
                    ctx.telemetry
                        .auth_ip_lockouts_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Err(GatewayError::Authentication(req.username.to_string()));
            }
        }
    };

    if let Some(ip) = req.peer_ip
        && !user.smpps.is_ip_allowed(ip)
    {
        return Err(GatewayError::Authorization(
            "client IP not in user ip_allowlist".into(),
        ));
    }

    if success.needs_md5_upgrade && user.password.is_legacy_md5() {
        schedule_md5_upgrade(
            user.clone(),
            password.to_owned(),
            ctx.config_store.clone(),
            ctx.snapshots.clone(),
        );
    }

    Ok(user)
}

/// Asynchronously upgrades a legacy MD5 password hash to Argon2id without blocking
/// the current request.
///
/// Re-fetches the latest user record from `config_store` after hashing and aborts if the
/// user was deleted, disabled, rotated (`auth_epoch` changed), or already upgraded, so a
/// slow background hash can never overwrite a concurrent revocation/disable.
pub(crate) fn schedule_md5_upgrade(
    user: User,
    plain_password: String,
    config_store: Arc<AnyConfigStore>,
    snapshots: Arc<SnapshotStore>,
) {
    let uid = user.uid;
    let original_epoch = user.auth_epoch;

    tokio::spawn(async move {
        let hashed =
            tokio::task::spawn_blocking(move || PasswordHash::hash_argon2(&plain_password))
                .await
                .ok()
                .and_then(Result::ok);

        let Some(new_hash) = hashed else {
            return;
        };

        match config_store
            .upgrade_user_password_if_epoch(&uid, original_epoch, &new_hash)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                debug!(
                    uid = %uid,
                    original_epoch,
                    "skipping stale MD5->Argon2id password upgrade (CAS guard)"
                );
                return;
            }
            Err(err) => {
                warn!(uid = %uid, error = %err, "failed to persist upgraded Argon2id password");
                return;
            }
        }

        // Atomically update the user's password inside the live snapshot via RCU only if
        // the user is still enabled at the exact same auth_epoch and still holds a legacy MD5 hash.
        let mut updated = false;
        snapshots.rcu(|current| {
            let needs_update = current.users_by_uid.get(&uid).is_some_and(|slot| {
                slot.enabled && slot.auth_epoch == original_epoch && slot.password.is_legacy_md5()
            });
            if !needs_update {
                return Arc::clone(current);
            }
            let mut next = (**current).clone();
            if let Some(slot) = next.users_by_uid.get_mut(&uid) {
                slot.password = new_hash.clone();
                updated = true;
            }
            Arc::new(next)
        });
        if updated {
            debug!(uid = %uid, "upgraded legacy MD5 password to Argon2id");
        }
    });
}

struct NormalizedMt {
    encoded_body: Bytes,
    coding: u8,
    priority: u8,
    registered_delivery: u8,
    http_dlr: Option<(String, HttpMethod, DlrLevel)>,
}

fn normalize_and_encode(
    source: MtSource,
    req: &MtSubmitRequest,
) -> Result<NormalizedMt, GatewayError> {
    if req.destination_addr.is_empty() {
        return Err(GatewayError::InvalidDestAddr(
            "destination_addr is required".into(),
        ));
    }
    if req.destination_addr.as_bytes().contains(&0) {
        return Err(GatewayError::InvalidDestAddr(
            "destination_addr must not contain NUL byte".into(),
        ));
    }
    if let Some(ref src) = req.source_addr
        && src.as_bytes().contains(&0)
    {
        return Err(GatewayError::InvalidSourceAddr(
            "source_addr must not contain NUL byte".into(),
        ));
    }
    if let Some(ref st) = req.service_type
        && st.as_bytes().contains(&0)
    {
        return Err(GatewayError::Validation(
            "service_type must not contain NUL byte".into(),
        ));
    }
    if let Some(ref vp) = req.validity_period
        && vp.as_bytes().contains(&0)
    {
        return Err(GatewayError::Validation(
            "validity_period must not contain NUL byte".into(),
        ));
    }
    if let Some(ref sdt) = req.schedule_delivery_time
        && sdt.as_bytes().contains(&0)
    {
        return Err(GatewayError::Validation(
            "schedule_delivery_time must not contain NUL byte".into(),
        ));
    }

    let priority = req.priority.unwrap_or(0);
    if priority > 3 {
        return Err(GatewayError::InvalidPriority(format!(
            "priority {priority} out of range 0..=3"
        )));
    }

    match source {
        MtSource::Http => {
            // Auto-enable dlr when dlr-url or dlr-level is provided.
            let dlr_enabled = req.dlr.unwrap_or(false)
                || req.dlr_url.as_deref().is_some_and(|u| !u.is_empty())
                || req.dlr_level.is_some();

            let http_dlr = if dlr_enabled {
                let raw_level = req.dlr_level.unwrap_or(1);
                let level = DlrLevel::from_u8(raw_level).ok_or_else(|| {
                    GatewayError::Validation(format!("invalid dlr-level: {raw_level}"))
                })?;
                let method = req.dlr_method.unwrap_or(HttpMethod::Post);
                let url = req
                    .dlr_url
                    .as_deref()
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| {
                        GatewayError::Validation("dlr-url is required when dlr is enabled".into())
                    })?
                    .to_owned();
                Some((url, method, level))
            } else {
                None
            };

            let coding = req.coding.unwrap_or(0);
            validate_data_coding(coding).map_err(|e| GatewayError::Validation(e.to_string()))?;

            let encoded_body = if let Some(ref hex_str) = req.hex_content {
                let bytes = hex::decode(hex_str.trim()).map_err(|e| {
                    GatewayError::InvalidContent(format!("invalid hex-content: {e}"))
                })?;
                Bytes::from(bytes)
            } else if let Some(ref text) = req.content {
                encode_text(text, coding)
                    .map_err(|e| GatewayError::InvalidContent(e.to_string()))?
            } else if let Some(ref raw) = req.raw_short_message {
                raw.clone()
            } else {
                Bytes::new()
            };

            let registered_delivery = match &http_dlr {
                Some((_, _, DlrLevel::TerminalOnly | DlrLevel::All)) => 0x01,
                _ => 0x00,
            };

            Ok(NormalizedMt {
                encoded_body,
                coding,
                priority,
                registered_delivery,
                http_dlr,
            })
        }
        MtSource::Smpps => {
            let coding = req.coding.unwrap_or(0);
            let encoded_body = req.raw_short_message.clone().unwrap_or_default();
            let registered_delivery = req.registered_delivery.unwrap_or(0);
            Ok(NormalizedMt {
                encoded_body,
                coding,
                priority,
                registered_delivery,
                http_dlr: None,
            })
        }
    }
}

fn initial_split(
    source: MtSource,
    req: &MtSubmitRequest,
    norm: &NormalizedMt,
    sar_ref: u16,
    config: &EngineConfig,
    user: &User,
) -> Result<Vec<SmsSegment>, GatewayError> {
    match source {
        MtSource::Http => {
            let segs = split_sms(
                norm.encoded_body.clone(),
                norm.coding,
                config.long_content_split,
                sar_ref,
                req.esm_class.unwrap_or(0),
                norm.registered_delivery,
                config.long_content_max_parts,
            );
            if segs.len() > 1 && !user.mt.authorizations.http_long_content {
                return Err(GatewayError::Authorization(
                    "Not allowed to send long content".into(),
                ));
            }
            Ok(segs)
        }
        MtSource::Smpps => Ok(vec![SmsSegment {
            payload: norm.encoded_body.clone(),
            esm_class: req.esm_class.unwrap_or(0),
            registered_delivery: norm.registered_delivery,
            sar_ref: req.sar_ref,
            sar_total: None,
            sar_seq: None,
            more_messages_to_send: None,
        }]),
    }
}

fn validate_credentials_and_filters(
    source: MtSource,
    req: &MtSubmitRequest,
    norm: &NormalizedMt,
    user: &User,
    snapshot: &GatewaySnapshot,
) -> Result<CompactString, GatewayError> {
    let authz = &user.mt.authorizations;

    match source {
        MtSource::Http if !authz.http_send => {
            return Err(GatewayError::Authorization(
                "Not allowed to send via HTTP".into(),
            ));
        }
        MtSource::Smpps if !authz.smpps_send => {
            return Err(GatewayError::Authorization(
                "Not allowed to send via SMPP".into(),
            ));
        }
        _ => {}
    }

    if (req.dlr_level.is_some()
        || (source == MtSource::Smpps && req.registered_delivery.is_some_and(|rd| rd != 0)))
        && !authz.set_dlr_level
    {
        return Err(GatewayError::Authorization(
            "Not allowed to set dlr-level".into(),
        ));
    }
    if source == MtSource::Http && req.dlr_method.is_some() && !authz.http_set_dlr_method {
        return Err(GatewayError::Authorization(
            "Not allowed to set dlr-method".into(),
        ));
    }
    if req.source_addr.as_deref().is_some_and(|s| !s.is_empty()) && !authz.set_source_address {
        return Err(GatewayError::Authorization(
            "Not allowed to set source_address".into(),
        ));
    }
    let priority_requested = match source {
        MtSource::Http => req.priority.is_some(),
        MtSource::Smpps => req.priority.is_some_and(|p| p != 0),
    };
    if priority_requested && !authz.set_priority {
        return Err(GatewayError::Authorization(
            "Not allowed to set priority".into(),
        ));
    }
    if req
        .validity_period
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        && !authz.set_validity_period
    {
        return Err(GatewayError::Authorization(
            "Not allowed to set validity_period".into(),
        ));
    }
    if (req.hex_content.is_some() || (source == MtSource::Http && req.raw_short_message.is_some()))
        && !authz.set_hex_content
    {
        return Err(GatewayError::Authorization(
            "Not allowed to set hex-content".into(),
        ));
    }
    if req
        .schedule_delivery_time
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        && !authz.set_schedule_delivery_time
    {
        return Err(GatewayError::Authorization(
            "Not allowed to set schedule_delivery_time".into(),
        ));
    }

    // Apply user's default source_address when not explicitly provided.
    let source_addr = req
        .source_addr
        .as_ref()
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| user.mt.defaults.source_address.clone())
        .unwrap_or_default();

    // Evaluate CompiledValueFilters (content matched against encoded short_message bytes!).
    if let Some(vf) = snapshot.compiled_value_filters.get(&user.uid) {
        if let Some(ref re) = vf.destination_address
            && !re.is_match(req.destination_addr.as_bytes())
        {
            return Err(GatewayError::InvalidDestAddr(
                "destination_address rejected by value filter".into(),
            ));
        }
        if let Some(ref re) = vf.source_address
            && !re.is_match(source_addr.as_bytes())
        {
            return Err(GatewayError::InvalidSourceAddr(
                "source_address rejected by value filter".into(),
            ));
        }
        if let Some(ref re) = vf.priority {
            let p_str = norm.priority.to_string();
            if !re.is_match(p_str.as_bytes()) {
                return Err(GatewayError::InvalidPriority(
                    "priority rejected by value filter".into(),
                ));
            }
        }
        if let Some(ref re) = vf.validity_period
            && let Some(ref vp) = req.validity_period
            && !vp.is_empty()
            && !re.is_match(vp.as_bytes())
        {
            return Err(GatewayError::Validation(
                "validity_period rejected by value filter".into(),
            ));
        }
        if let Some(ref re) = vf.content {
            let decoded = decode_text(&norm.encoded_body, norm.coding);
            if !re.is_match(decoded.as_bytes()) {
                return Err(GatewayError::InvalidContent(
                    "content rejected by value filter".into(),
                ));
            }
        }
    }

    Ok(source_addr)
}

fn apply_connector_defaults_and_overrides(
    routable: &mut RoutableMt,
    conn: &smsg_core::SmppClientConfig,
    req: &MtSubmitRequest,
    source: MtSource,
    interceptor_mutated_body_or_esm: bool,
) {
    let locks = routable.locks;

    if routable.source_addr.is_empty()
        && !locks.contains(PduParamLocks::SOURCE_ADDR)
        && let Some(ref def_src) = conn.source_addr
    {
        routable.source_addr = def_src.clone();
    }

    if !locks.contains(PduParamLocks::PROTOCOL_ID) {
        routable.protocol_id = req.protocol_id.unwrap_or(conn.protocol_id);
    }
    if !locks.contains(PduParamLocks::REPLACE_IF_PRESENT) {
        routable.replace_if_present_flag = req
            .replace_if_present_flag
            .unwrap_or(conn.replace_if_present_flag);
    }

    let (_, default_src_ton, default_src_npi) = resolve_address_ton_npi(
        &routable.source_addr,
        conn.source_addr_ton,
        conn.source_addr_npi,
        conn.auto_detect_ton_npi,
    );
    let (_, default_dst_ton, default_dst_npi) = resolve_address_ton_npi(
        &routable.destination_addr,
        conn.dest_addr_ton,
        conn.dest_addr_npi,
        conn.auto_detect_ton_npi,
    );

    let smpp_src_is_unknown = source == MtSource::Smpps
        && conn.apply_ton_npi_on_unknown
        && req.source_addr_ton == Some(0)
        && req.source_addr_npi == Some(0);
    let smpp_dst_is_unknown = source == MtSource::Smpps
        && conn.apply_ton_npi_on_unknown
        && req.dest_addr_ton == Some(0)
        && req.dest_addr_npi == Some(0);

    if !locks.contains(PduParamLocks::DEST_ADDR_TON) {
        routable.dest_addr_ton = if smpp_dst_is_unknown {
            default_dst_ton
        } else {
            req.dest_addr_ton.unwrap_or(default_dst_ton)
        };
    }
    if !locks.contains(PduParamLocks::DEST_ADDR_NPI) {
        routable.dest_addr_npi = if smpp_dst_is_unknown {
            default_dst_npi
        } else {
            req.dest_addr_npi.unwrap_or(default_dst_npi)
        };
    }
    if !locks.contains(PduParamLocks::SOURCE_ADDR_TON) {
        routable.source_addr_ton = if routable.source_addr.is_empty() {
            0
        } else if smpp_src_is_unknown {
            default_src_ton
        } else {
            req.source_addr_ton.unwrap_or(default_src_ton)
        };
    }
    if !locks.contains(PduParamLocks::SOURCE_ADDR_NPI) {
        routable.source_addr_npi = if routable.source_addr.is_empty() {
            0
        } else if smpp_src_is_unknown {
            default_src_npi
        } else {
            req.source_addr_npi.unwrap_or(default_src_npi)
        };
    }

    // Strip leading '+' on wire for International E.164 addresses (TON=1, jookies/jasmin#357).
    let norm_src = normalize_wire_address(&routable.source_addr, routable.source_addr_ton);
    if norm_src.len() != routable.source_addr.len() {
        routable.source_addr = CompactString::new(norm_src);
    }
    let norm_dst = normalize_wire_address(&routable.destination_addr, routable.dest_addr_ton);
    if norm_dst.len() != routable.destination_addr.len() {
        routable.destination_addr = CompactString::new(norm_dst);
    }

    if !locks.contains(PduParamLocks::SERVICE_TYPE) {
        routable.service_type = req
            .service_type
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| conn.service_type.clone());
    }
    if !locks.contains(PduParamLocks::SM_DEFAULT_MSG_ID) {
        routable.sm_default_msg_id = req.sm_default_msg_id.unwrap_or(conn.sm_default_msg_id);
    }
    if !locks.contains(PduParamLocks::PRIORITY_FLAG) {
        routable.priority_flag = req.priority.unwrap_or(conn.priority_flag);
    }
    if !locks.contains(PduParamLocks::SCHEDULE_DELIVERY_TIME) {
        routable.schedule_delivery_time =
            req.schedule_delivery_time.clone().filter(|s| !s.is_empty());
    }
    if !locks.contains(PduParamLocks::VALIDITY_PERIOD) {
        routable.validity_period = req
            .validity_period
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| conn.validity_period.clone());
    }

    if source == MtSource::Http && req.esm_class.is_none() && !interceptor_mutated_body_or_esm {
        routable.esm_class = conn.esm_class;
    }
}

fn validate_final_routable_fields(routable: &RoutableMt) -> Result<(), GatewayError> {
    validate_smpp_address(&routable.destination_addr, routable.dest_addr_ton, false)
        .map_err(|e| GatewayError::InvalidDestAddr(format!("invalid destination_addr: {e}")))?;
    validate_smpp_address(&routable.source_addr, routable.source_addr_ton, true)
        .map_err(|e| GatewayError::InvalidSourceAddr(format!("invalid source_addr: {e}")))?;
    if routable.service_type.as_bytes().contains(&0) {
        return Err(GatewayError::Validation(
            "service_type must not contain NUL byte".into(),
        ));
    }
    if let Some(ref vp) = routable.validity_period
        && vp.as_bytes().contains(&0)
    {
        return Err(GatewayError::Validation(
            "validity_period must not contain NUL byte".into(),
        ));
    }
    if let Some(ref sdt) = routable.schedule_delivery_time
        && sdt.as_bytes().contains(&0)
    {
        return Err(GatewayError::Validation(
            "schedule_delivery_time must not contain NUL byte".into(),
        ));
    }
    Ok(())
}

/// Converts HTTP/gRPC integer-minute `validity_period` strings (e.g. `"60"`, `"2880"`)
/// into canonical 16-char SMPP relative time (`YYMMDDhhmmsstnnR`) so carriers never
/// reject raw minute integers with `ESME_RINVEXPIRY` (`jookies/jasmin#623`).
pub(crate) fn normalize_validity_period(
    vp: Option<CompactString>,
) -> Result<Option<CompactString>, GatewayError> {
    let Some(raw) = vp else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if SmppTime::parse(trimmed).is_ok() {
        return Ok(Some(CompactString::new(trimmed)));
    }
    if let Ok(mins) = trimmed.parse::<u64>() {
        if mins == 0 {
            return Err(GatewayError::Validation(
                "validity_period minutes must be > 0".into(),
            ));
        }
        let smpp = SmppTime::from_relative_duration(Duration::from_secs(mins.saturating_mul(60)));
        return Ok(Some(CompactString::new(smpp.to_smpp_string())));
    }
    Err(GatewayError::Validation(format!(
        "invalid validity_period '{trimmed}'"
    )))
}

fn compute_expires_at(validity_period: Option<&str>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let vp = validity_period?.trim();
    if vp.is_empty() {
        return None;
    }
    if let Ok(smpp_time) = SmppTime::parse(vp) {
        return smpp_time.to_utc().or_else(|| {
            smpp_time
                .to_relative_duration()
                .and_then(|d| ChronoDuration::from_std(d).ok())
                .map(|d| now + d)
        });
    }
    // HTTP API passes validity-period in minutes (integer string).
    if let Ok(mins) = vp.parse::<i64>()
        && mins > 0
    {
        return Some(now + ChronoDuration::minutes(mins));
    }
    None
}

pub(crate) async fn reserve_charge_spec(
    ledger: &Arc<AnyLedger>,
    uid: &Uid,
    spec: &ChargeSpec,
) -> Result<Option<ChargeReservation>, GatewayError> {
    if spec.required_balance <= Money::ZERO
        && spec.early_charge <= Money::ZERO
        && spec.late_charge <= Money::ZERO
        && spec.sms_count == 0
    {
        return Ok(None);
    }

    match ledger.try_charge_fast(uid, spec) {
        FastCharge::Reserved(res) => Ok(Some(res)),
        FastCharge::Denied(err) => Err(err),
        FastCharge::NeedsAsync => match ledger.charge_slow(uid, spec).await {
            Ok(Ok(res)) => Ok(Some(res)),
            Ok(Err(err)) => Err(err),
            Err(store_err) => Err(GatewayError::Internal(format!(
                "ledger charge failed: {store_err}"
            ))),
        },
    }
}

async fn reserve_charge(
    ledger: &Arc<AnyLedger>,
    uid: &Uid,
    bill: &smsg_router::SubmitSmBill,
) -> Result<Option<ChargeReservation>, GatewayError> {
    if bill.total_required_balance() <= Money::ZERO && bill.decrement_sms_count == 0 {
        return Ok(None);
    }
    let spec = ChargeSpec {
        required_balance: bill.total_required_balance(),
        early_charge: bill.upfront_charge(),
        late_charge: bill.settlement_per_part(),
        sms_count: bill.decrement_sms_count,
        parts: bill.parts.min(u8::MAX as u64) as u8,
    };

    reserve_charge_spec(ledger, uid, &spec).await
}

/// Helper to read `MtQuotas` from live ledger or snapshot fallback.
pub fn effective_quotas(ledger: &AnyLedger, user: &User) -> MtQuotas {
    ledger
        .get_quotas(&user.uid)
        .unwrap_or_else(|| user.mt.quotas.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_sar_ref_never_emits_zero_low_byte_or_zero_u16() {
        for _ in 0..600 {
            let r = next_sar_ref();
            assert_ne!(r, 0, "16-bit SAR ref must never be 0x0000");
            assert_ne!(
                (r & 0xFF) as u8,
                0,
                "8-bit concat ref low byte must never be 0x00 (got 0x{r:04X})"
            );
        }
    }

    #[test]
    fn normalize_validity_period_converts_integer_minutes_to_16_char_smpp_time() {
        assert_eq!(
            normalize_validity_period(Some(CompactString::const_new("60")))
                .unwrap()
                .as_deref(),
            Some("000000010000000R")
        );
        assert_eq!(
            normalize_validity_period(Some(CompactString::const_new("2880")))
                .unwrap()
                .as_deref(),
            Some("000002000000000R")
        );
        assert_eq!(
            normalize_validity_period(Some(CompactString::const_new("000001000000000R")))
                .unwrap()
                .as_deref(),
            Some("000001000000000R")
        );
        assert!(normalize_validity_period(Some(CompactString::const_new("0"))).is_err());
        assert!(normalize_validity_period(Some(CompactString::const_new("not-a-time"))).is_err());
    }
}
