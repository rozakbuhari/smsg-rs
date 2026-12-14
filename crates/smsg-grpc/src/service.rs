use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use compact_str::CompactString;
use futures_util::Stream;
use futures_util::stream::{self, StreamExt};
use ipnet::IpNet;
use smsg_core::{
    CustomTlv, GatewayError, HttpMethod, Money, TRACEPARENT_HEADER,
    TlvValueType as CoreTlvValueType, Uid, extract_forwarded_client_ip, smpp_status,
};
use smsg_engine::{GatewayEngine, GatewayTelemetry, MtSource, MtSubmitRequest, is_api_key_token};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::{Request, Response, Status, Streaming};

use crate::proto::smsg_gateway_server::SmsgGateway;
use crate::proto::{
    BalanceRequest, BalanceResponse, CustomTlvProto, DlrMethod, MessageStatusRequest,
    MessageStatusResponse, PingRequest, PingResponse, RateRequest, RateResponse, SubmitAck,
    SubmitBatchRequest, SubmitBatchResponse, SubmitRequest, SubmitResponse,
    TlvValueType as ProtoTlvValueType,
};

/// Default maximum number of messages accepted in a single `SubmitBatch` request.
pub const MAX_GRPC_BATCH_SIZE: usize = 10_000;
/// Default concurrency for processing items inside a `SubmitBatch` request.
pub const DEFAULT_BATCH_CONCURRENCY: usize = 64;
/// Default maximum concurrent in-flight submissions per `StreamSubmit` stream.
pub const DEFAULT_STREAM_MAX_IN_FLIGHT: usize = 256;
/// Default maximum number of concurrently open `StreamSubmit` streams per service.
pub const DEFAULT_GRPC_MAX_CONCURRENT_STREAMS: usize = 512;
/// Default time a `StreamSubmit` stream may stay open without receiving an inbound item.
pub const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const STREAM_ACK_CHANNEL_CAP: usize = 512;

/// Runtime options for [`SmsgGatewayService`].
#[derive(Debug, Clone)]
pub struct SmsgGatewayServiceConfig {
    /// CIDRs of trusted reverse proxies whose `x-forwarded-for` / `x-real-ip`
    /// metadata headers may be honored for client IP extraction.
    pub trusted_proxies: Vec<IpNet>,
    /// Maximum number of messages accepted in a single `SubmitBatch` request.
    pub max_batch_size: usize,
    /// Maximum concurrent in-flight submissions per `StreamSubmit` stream.
    pub stream_max_in_flight: usize,
    /// Maximum number of concurrently open `StreamSubmit` streams; extra streams are
    /// rejected with `RESOURCE_EXHAUSTED`.
    pub max_concurrent_streams: usize,
    /// Maximum time a `StreamSubmit` stream may wait for its next inbound item.
    pub stream_idle_timeout: Duration,
}

impl Default for SmsgGatewayServiceConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            max_batch_size: MAX_GRPC_BATCH_SIZE,
            stream_max_in_flight: DEFAULT_STREAM_MAX_IN_FLIGHT,
            max_concurrent_streams: DEFAULT_GRPC_MAX_CONCURRENT_STREAMS,
            stream_idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
        }
    }
}

/// RAII guard that increments `grpc_active_streams` on creation and decrements it on drop.
struct ActiveStreamGuard {
    telemetry: Arc<GatewayTelemetry>,
}

impl ActiveStreamGuard {
    fn new(telemetry: Arc<GatewayTelemetry>) -> Self {
        telemetry
            .grpc_active_streams
            .fetch_add(1, Ordering::Relaxed);
        Self { telemetry }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.telemetry
            .grpc_active_streams
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Outbound `StreamSubmit` acknowledgement stream holding an RAII [`ActiveStreamGuard`] so
/// `engine.telemetry.grpc_active_streams` always returns to 0 once the stream finishes or drops.
pub struct ActiveAckStream {
    inner: ReceiverStream<Result<SubmitAck, Status>>,
    _guard: ActiveStreamGuard,
    _stream_permit: OwnedSemaphorePermit,
}

impl Stream for ActiveAckStream {
    type Item = Result<SubmitAck, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

/// Extracted gRPC caller credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GrpcAuth {
    Basic { username: String, password: String },
    ApiKey(String),
}

/// gRPC v2 service implementation backed by [`GatewayEngine`].
#[derive(Clone)]
pub struct SmsgGatewayService {
    engine: Arc<GatewayEngine>,
    trusted_proxies: Arc<[IpNet]>,
    max_batch_size: usize,
    stream_max_in_flight: usize,
    stream_semaphore: Arc<Semaphore>,
    stream_idle_timeout: Duration,
    shutdown_token: CancellationToken,
}

impl SmsgGatewayService {
    pub fn new(engine: Arc<GatewayEngine>) -> Self {
        Self::with_config(engine, SmsgGatewayServiceConfig::default())
    }

    pub fn with_config(engine: Arc<GatewayEngine>, cfg: SmsgGatewayServiceConfig) -> Self {
        let shutdown_token = engine.cancel.clone();
        Self {
            engine,
            trusted_proxies: Arc::from(cfg.trusted_proxies),
            max_batch_size: cfg.max_batch_size,
            stream_max_in_flight: cfg.stream_max_in_flight.max(1),
            stream_semaphore: Arc::new(Semaphore::new(cfg.max_concurrent_streams.max(1))),
            stream_idle_timeout: cfg.stream_idle_timeout,
            shutdown_token,
        }
    }

    /// Attaches a listener/server shutdown token so open `StreamSubmit` streams terminate
    /// promptly when either `engine.cancel` or `shutdown_token` is cancelled.
    pub fn with_shutdown_token(mut self, shutdown_token: CancellationToken) -> Self {
        self.shutdown_token = shutdown_token;
        self
    }

    #[inline]
    fn record_rpc<T>(&self, res: Result<Response<T>, Status>) -> Result<Response<T>, Status> {
        self.engine
            .telemetry
            .grpc_requests_total
            .fetch_add(1, Ordering::Relaxed);
        if res.is_err() {
            self.engine
                .telemetry
                .grpc_errors_total
                .fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    async fn authenticate_caller(
        &self,
        auth: &GrpcAuth,
        required_api_key_scope: Option<&str>,
        peer_ip: Option<IpAddr>,
    ) -> Result<Uid, GatewayError> {
        match auth {
            GrpcAuth::ApiKey(token) => self
                .engine
                .authenticate_api_key(token, required_api_key_scope, peer_ip)
                .await
                .map(|user| user.uid),
            GrpcAuth::Basic { username, password } => {
                if let Some(ip) = peer_ip
                    && self.engine.auth_cache.is_ip_blocked(ip)
                {
                    self.engine
                        .telemetry
                        .auth_ip_lockouts_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(GatewayError::Authentication(username.clone()));
                }

                let snapshot = self.engine.snapshots.load_full();
                let Some(user) = snapshot.user_by_username(username.as_str()) else {
                    if let Some(ip) = peer_ip
                        && self.engine.auth_cache.record_auth_failure(ip)
                    {
                        self.engine
                            .telemetry
                            .auth_ip_lockouts_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(GatewayError::Authentication(username.clone()));
                };
                let group_enabled = snapshot.is_group_enabled(&user.gid);

                let success = if let Some(hit) =
                    self.engine
                        .auth_cache
                        .try_verify_cached(user, group_enabled, password)
                {
                    self.engine
                        .telemetry
                        .auth_cache_hits_total
                        .fetch_add(1, Ordering::Relaxed);
                    hit
                } else {
                    self.engine
                        .telemetry
                        .auth_cache_misses_total
                        .fetch_add(1, Ordering::Relaxed);
                    match self
                        .engine
                        .auth_cache
                        .verify(user, group_enabled, password, peer_ip)
                        .await
                    {
                        Some(ok) => ok,
                        None => {
                            if let Some(ip) = peer_ip
                                && self.engine.auth_cache.is_ip_blocked(ip)
                            {
                                self.engine
                                    .telemetry
                                    .auth_ip_lockouts_total
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            return Err(GatewayError::Authentication(username.clone()));
                        }
                    }
                };

                if let Some(ip) = peer_ip
                    && !user.smpps.is_ip_allowed(ip)
                {
                    return Err(GatewayError::Authorization(
                        "client IP not in user ip_allowlist".into(),
                    ));
                }

                Ok(success.uid)
            }
        }
    }
}

/// Extracts the effective client IP for a gRPC request.
///
/// Only honors `x-forwarded-for` (rightmost untrusted hop, scanned byte-safely
/// right-to-left) and rightmost `x-real-ip` (only when `x-forwarded-for` is
/// absent) when `remote_addr` belongs to one of `trusted_proxies`; otherwise
/// returns `remote_addr`'s canonical IP.
pub fn extract_client_ip(
    remote_addr: Option<SocketAddr>,
    metadata: &MetadataMap,
    trusted_proxies: &[IpNet],
) -> Option<IpAddr> {
    let peer = remote_addr?.ip();
    Some(extract_forwarded_client_ip(
        peer,
        trusted_proxies,
        metadata
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| v.as_bytes()),
        metadata.get_all("x-real-ip").iter().map(|v| v.as_bytes()),
    ))
}

/// Extracts caller credentials from:
/// - `authorization: Bearer smsg_live_...` (revocable API key)
/// - `authorization: Basic <base64(username:password)>`
/// - `x-username` + `x-password` gRPC metadata headers
/// - `x-smsg-username` + `x-smsg-password` gRPC metadata headers
fn extract_credentials(metadata: &MetadataMap) -> Result<GrpcAuth, Status> {
    if let Some(auth_val) = metadata.get("authorization") {
        let raw = auth_val
            .to_str()
            .map_err(|_| Status::unauthenticated("malformed authorization metadata"))?;
        if let Some(rest) = raw
            .strip_prefix("Bearer ")
            .or_else(|| raw.strip_prefix("bearer "))
        {
            let token = rest.trim();
            if !is_api_key_token(token) {
                return Err(Status::unauthenticated(
                    "invalid bearer token (expected smsg_live_ API key)",
                ));
            }
            return Ok(GrpcAuth::ApiKey(token.to_owned()));
        }
        if let Some(rest) = raw
            .strip_prefix("Basic ")
            .or_else(|| raw.strip_prefix("basic "))
        {
            let b64 = rest.trim();
            let decoded = BASE64_STANDARD
                .decode(b64)
                .map_err(|_| Status::unauthenticated("invalid base64 in authorization header"))?;
            let text = String::from_utf8(decoded)
                .map_err(|_| Status::unauthenticated("invalid utf-8 in authorization header"))?;
            let (user, pass) = text
                .split_once(':')
                .ok_or_else(|| Status::unauthenticated("malformed basic auth credentials"))?;
            if user.is_empty() {
                return Err(Status::unauthenticated("empty username in authorization"));
            }
            return Ok(GrpcAuth::Basic {
                username: user.to_owned(),
                password: pass.to_owned(),
            });
        }
        return Err(Status::unauthenticated("unsupported authorization scheme"));
    }

    if let Some(username) = metadata
        .get("x-username")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let password = metadata
            .get("x-password")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::unauthenticated("missing x-password metadata"))?;
        return Ok(GrpcAuth::Basic {
            username: username.to_owned(),
            password: password.to_owned(),
        });
    }

    if let Some(username) = metadata
        .get("x-smsg-username")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let password = metadata
            .get("x-smsg-password")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::unauthenticated("missing x-smsg-password metadata"))?;
        return Ok(GrpcAuth::Basic {
            username: username.to_owned(),
            password: password.to_owned(),
        });
    }

    Err(Status::unauthenticated(
        "missing credentials (use authorization, x-username/x-password, or x-smsg-username/x-smsg-password)",
    ))
}

/// Maps a [`GatewayError`] to the corresponding [`tonic::Status`].
pub fn gateway_error_to_status(err: GatewayError) -> Status {
    let msg = err.to_string();
    match err {
        GatewayError::Authentication(_) => Status::unauthenticated(msg),
        GatewayError::Authorization(_)
        | GatewayError::BindDenied(_)
        | GatewayError::Charging(_) => Status::permission_denied(msg),
        GatewayError::ThroughputExceeded | GatewayError::QueueFull(_) => {
            Status::resource_exhausted(msg)
        }
        GatewayError::RouteNotFound | GatewayError::ConnectorNotFound => {
            Status::failed_precondition(msg)
        }
        GatewayError::Validation(_)
        | GatewayError::InvalidDestAddr(_)
        | GatewayError::InvalidSourceAddr(_)
        | GatewayError::InvalidPriority(_)
        | GatewayError::InvalidContent(_)
        | GatewayError::InterceptorFailed(_)
        | GatewayError::InterceptorRejected { .. } => Status::invalid_argument(msg),
        GatewayError::Conflict(_) => Status::already_exists(msg),
        GatewayError::InterceptorUnavailable(_) => Status::unavailable(msg),
        GatewayError::Internal(inner) => {
            tracing::error!(error = %inner, "internal gateway error on gRPC v2 API");
            Status::internal("Internal server error")
        }
    }
}

fn parse_dlr_method(raw: i32) -> Result<Option<HttpMethod>, GatewayError> {
    match DlrMethod::try_from(raw) {
        Ok(DlrMethod::Unspecified) => Ok(None),
        Ok(DlrMethod::Get) => Ok(Some(HttpMethod::Get)),
        Ok(DlrMethod::Post) => Ok(Some(HttpMethod::Post)),
        Err(_) => Err(GatewayError::Validation(format!(
            "invalid dlr_method enum value {raw}"
        ))),
    }
}

fn parse_tlv_value_type(raw: i32) -> Result<CoreTlvValueType, GatewayError> {
    match ProtoTlvValueType::try_from(raw) {
        Ok(ProtoTlvValueType::OctetString) => Ok(CoreTlvValueType::OctetString),
        Ok(ProtoTlvValueType::COctetString) => Ok(CoreTlvValueType::COctetString),
        Ok(ProtoTlvValueType::Uint8) => Ok(CoreTlvValueType::Int1),
        Ok(ProtoTlvValueType::Uint16) => Ok(CoreTlvValueType::Int2),
        Ok(ProtoTlvValueType::Uint32) => Ok(CoreTlvValueType::Int4),
        Ok(ProtoTlvValueType::Unspecified) => Err(GatewayError::Validation(
            "custom_tlv value_type must not be TLV_VALUE_TYPE_UNSPECIFIED".into(),
        )),
        Err(_) => Err(GatewayError::Validation(format!(
            "invalid custom_tlv value_type enum value {raw}"
        ))),
    }
}

fn map_custom_tlv(tlv: CustomTlvProto) -> Result<CustomTlv, GatewayError> {
    let tag = u16::try_from(tlv.tag).map_err(|_| {
        GatewayError::Validation(format!("custom_tlv tag {} out of u16 range", tlv.tag))
    })?;
    let value_type = parse_tlv_value_type(tlv.value_type)?;
    Ok(CustomTlv {
        tag,
        value_type,
        value: Bytes::from(tlv.value),
    })
}

fn extract_traceparent(metadata: &MetadataMap) -> Option<String> {
    metadata
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn apply_auth(req: &mut MtSubmitRequest, auth: &GrpcAuth) {
    match auth {
        GrpcAuth::Basic { username, password } => {
            req.username = CompactString::from(username.as_str());
            req.password = Some(CompactString::from(password.as_str()));
        }
        GrpcAuth::ApiKey(token) => {
            req.api_key = Some(CompactString::from(token.as_str()));
        }
    }
}

fn map_submit_request(
    req: SubmitRequest,
    auth: &GrpcAuth,
    peer_ip: Option<IpAddr>,
    traceparent: Option<String>,
) -> Result<MtSubmitRequest, GatewayError> {
    let coding = req
        .coding
        .map(|c| {
            u8::try_from(c)
                .map_err(|_| GatewayError::Validation(format!("coding {c} out of u8 range")))
        })
        .transpose()?;

    let priority = req
        .priority
        .map(|p| {
            u8::try_from(p)
                .map_err(|_| GatewayError::InvalidPriority(format!("priority {p} out of range")))
        })
        .transpose()?;

    let dlr_level = req
        .dlr_level
        .map(|l| {
            u8::try_from(l)
                .map_err(|_| GatewayError::Validation(format!("dlr_level {l} out of u8 range")))
        })
        .transpose()?;

    let dlr_method = parse_dlr_method(req.dlr_method)?;

    let mut custom_tlvs = smallvec::SmallVec::with_capacity(req.custom_tlvs.len());
    for tlv in req.custom_tlvs {
        custom_tlvs.push(map_custom_tlv(tlv)?);
    }

    let tags = req
        .tags
        .into_iter()
        .filter(|t| !t.is_empty())
        .map(CompactString::from)
        .collect();

    if req.content.is_some() && req.raw_content.is_some() {
        return Err(GatewayError::Validation(
            "cannot specify both content and raw_content simultaneously".into(),
        ));
    }

    let client_ref = (!req.client_ref.is_empty()).then(|| CompactString::from(req.client_ref));
    let idempotency_key = req.idempotency_key.map(|k| CompactString::from(k.trim()));

    let mut mt_req = MtSubmitRequest {
        peer_ip,
        source_addr: req.from.filter(|s| !s.is_empty()).map(CompactString::from),
        destination_addr: CompactString::from(req.to),
        content: req.content,
        raw_short_message: req.raw_content.map(Bytes::from),
        coding,
        priority,
        validity_period: req
            .validity_period_mins
            .map(|m| CompactString::from(m.to_string())),
        schedule_delivery_time: req.sdt.filter(|s| !s.is_empty()).map(CompactString::from),
        dlr: req.dlr,
        dlr_url: req.dlr_url.filter(|s| !s.is_empty()),
        dlr_level,
        dlr_method,
        tags,
        custom_tlvs,
        traceparent,
        client_ref,
        source_connector: Some(CompactString::const_new("grpc")),
        idempotency_key,
        ..Default::default()
    };
    apply_auth(&mut mt_req, auth);
    Ok(mt_req)
}

fn map_rate_request(
    req: RateRequest,
    auth: &GrpcAuth,
    peer_ip: Option<IpAddr>,
    traceparent: Option<String>,
) -> Result<MtSubmitRequest, GatewayError> {
    if req.content.is_some() && req.raw_content.is_some() {
        return Err(GatewayError::Validation(
            "cannot specify both content and raw_content simultaneously".into(),
        ));
    }

    let coding = req
        .coding
        .map(|c| {
            u8::try_from(c)
                .map_err(|_| GatewayError::Validation(format!("coding {c} out of u8 range")))
        })
        .transpose()?;

    let priority = req
        .priority
        .map(|p| {
            u8::try_from(p)
                .map_err(|_| GatewayError::InvalidPriority(format!("priority {p} out of range")))
        })
        .transpose()?;

    let tags = req
        .tags
        .into_iter()
        .filter(|t| !t.is_empty())
        .map(CompactString::from)
        .collect();

    let mut mt_req = MtSubmitRequest {
        peer_ip,
        source_addr: req.from.filter(|s| !s.is_empty()).map(CompactString::from),
        destination_addr: CompactString::from(req.to),
        content: req.content,
        raw_short_message: req.raw_content.map(Bytes::from),
        coding,
        priority,
        validity_period: req
            .validity_period_mins
            .map(|m| CompactString::from(m.to_string())),
        tags,
        traceparent,
        ..Default::default()
    };
    apply_auth(&mut mt_req, auth);
    Ok(mt_req)
}

async fn submit_to_ack(
    engine: &GatewayEngine,
    req: SubmitRequest,
    auth: &GrpcAuth,
    authenticated_uid: Option<Uid>,
    peer_ip: Option<IpAddr>,
    traceparent: Option<String>,
) -> SubmitAck {
    let client_ref = req.client_ref.clone();
    let mut mt_req = match map_submit_request(req, auth, peer_ip, traceparent) {
        Ok(r) => r,
        Err(err) => {
            return SubmitAck {
                client_ref,
                ok: false,
                message_id: String::new(),
                parts: 0,
                error: err.to_string(),
                smpp_status: err.smpp_status(),
                unit_rate_micros: 0,
                idempotency_replayed: false,
            };
        }
    };
    if let Some(uid) = authenticated_uid {
        mt_req.authenticated_uid = Some(uid);
        mt_req.api_key = None;
        mt_req.password = None;
    }

    match engine.submit_mt(MtSource::Http, mt_req).await {
        Ok(res) => {
            let message_id = res
                .custom_message_id
                .map(|s| s.into_string())
                .unwrap_or_else(|| res.msg_id.to_string());
            SubmitAck {
                client_ref,
                ok: true,
                message_id,
                parts: res.parts as u32,
                error: String::new(),
                smpp_status: smpp_status::ESME_ROK,
                unit_rate_micros: res.unit_rate_micros,
                idempotency_replayed: res.idempotency_replayed,
            }
        }
        Err(err) => SubmitAck {
            client_ref,
            ok: false,
            message_id: String::new(),
            parts: 0,
            error: err.to_string(),
            smpp_status: err.smpp_status(),
            unit_rate_micros: 0,
            idempotency_replayed: false,
        },
    }
}

#[tonic::async_trait]
impl SmsgGateway for SmsgGatewayService {
    type StreamSubmitStream = ActiveAckStream;

    async fn ping(&self, _request: Request<PingRequest>) -> Result<Response<PingResponse>, Status> {
        self.record_rpc(Ok(Response::new(PingResponse {
            message: "smsg-rs/PONG".to_owned(),
        })))
    }

    async fn get_balance(
        &self,
        request: Request<BalanceRequest>,
    ) -> Result<Response<BalanceResponse>, Status> {
        let res = async {
            let peer_ip = extract_client_ip(
                request.remote_addr(),
                request.metadata(),
                &self.trusted_proxies,
            );
            let auth = extract_credentials(request.metadata())?;
            let bal = match &auth {
                GrpcAuth::Basic { username, password } => self
                    .engine
                    .get_balance(username, password, peer_ip)
                    .await
                    .map_err(gateway_error_to_status)?,
                GrpcAuth::ApiKey(token) => self
                    .engine
                    .get_balance_with_api_key(token, peer_ip)
                    .await
                    .map_err(gateway_error_to_status)?,
            };

            Ok(Response::new(BalanceResponse {
                balance_micros: bal.balance.map(Money::micros),
                sms_count: bal.sms_count,
            }))
        }
        .await;
        self.record_rpc(res)
    }

    async fn check_rate(
        &self,
        request: Request<RateRequest>,
    ) -> Result<Response<RateResponse>, Status> {
        let res = async {
            let peer_ip = extract_client_ip(
                request.remote_addr(),
                request.metadata(),
                &self.trusted_proxies,
            );
            let auth = extract_credentials(request.metadata())?;
            let traceparent = extract_traceparent(request.metadata());
            let mt_req = map_rate_request(request.into_inner(), &auth, peer_ip, traceparent)
                .map_err(gateway_error_to_status)?;
            let rate = self
                .engine
                .check_rate(mt_req)
                .await
                .map_err(gateway_error_to_status)?;

            Ok(Response::new(RateResponse {
                unit_rate_micros: rate.unit_rate.micros(),
                submit_sm_count: rate.submit_sm_count as u32,
            }))
        }
        .await;
        self.record_rpc(res)
    }

    async fn submit(
        &self,
        request: Request<SubmitRequest>,
    ) -> Result<Response<SubmitResponse>, Status> {
        let res = async {
            let peer_ip = extract_client_ip(
                request.remote_addr(),
                request.metadata(),
                &self.trusted_proxies,
            );
            let auth = extract_credentials(request.metadata())?;
            let traceparent = extract_traceparent(request.metadata());
            let mt_req = map_submit_request(request.into_inner(), &auth, peer_ip, traceparent)
                .map_err(gateway_error_to_status)?;
            let sub = self
                .engine
                .submit_mt(MtSource::Http, mt_req)
                .await
                .map_err(gateway_error_to_status)?;

            let message_id = sub
                .custom_message_id
                .map(|s| s.into_string())
                .unwrap_or_else(|| sub.msg_id.to_string());

            let mut resp = Response::new(SubmitResponse {
                message_id,
                parts: sub.parts as u32,
                unit_rate_micros: sub.unit_rate_micros,
                idempotency_replayed: sub.idempotency_replayed,
            });
            if let Some(tp) = sub.traceparent.as_deref()
                && let Ok(val) = MetadataValue::try_from(tp)
            {
                resp.metadata_mut().insert(TRACEPARENT_HEADER, val);
            }
            Ok(resp)
        }
        .await;
        self.record_rpc(res)
    }

    async fn submit_batch(
        &self,
        request: Request<SubmitBatchRequest>,
    ) -> Result<Response<SubmitBatchResponse>, Status> {
        let res = async {
            let peer_ip = extract_client_ip(
                request.remote_addr(),
                request.metadata(),
                &self.trusted_proxies,
            );
            let auth = extract_credentials(request.metadata())?;
            let traceparent = extract_traceparent(request.metadata());

            // Enforce authentication and `http_bulk` authorization ONCE upfront before
            // iterating items or spawning any work.
            let authed_uid = match &auth {
                GrpcAuth::Basic { username, password } => self
                    .engine
                    .authorize_http_bulk(username, password, peer_ip)
                    .await
                    .map_err(gateway_error_to_status)?,
                GrpcAuth::ApiKey(token) => self
                    .engine
                    .authorize_http_bulk_with_api_key(token, peer_ip)
                    .await
                    .map_err(gateway_error_to_status)?,
            };

            let messages = request.into_inner().messages;
            if messages.len() > self.max_batch_size {
                return Err(Status::invalid_argument(format!(
                    "batch size {} exceeds maximum allowed ({})",
                    messages.len(),
                    self.max_batch_size
                )));
            }

            let engine = Arc::clone(&self.engine);
            let auth_arc = Arc::new(auth);

            let results: Vec<SubmitAck> = stream::iter(messages)
                .map(|msg| {
                    let engine = Arc::clone(&engine);
                    let auth = Arc::clone(&auth_arc);
                    let uid = authed_uid.clone();
                    let tp = traceparent.clone();
                    async move { submit_to_ack(&engine, msg, &auth, Some(uid), peer_ip, tp).await }
                })
                .buffered(DEFAULT_BATCH_CONCURRENCY)
                .collect()
                .await;

            let mut accepted = 0u64;
            let mut failed = 0u64;
            for ack in &results {
                if ack.ok {
                    accepted += 1;
                } else {
                    failed += 1;
                }
            }

            Ok(Response::new(SubmitBatchResponse {
                accepted,
                failed,
                results,
            }))
        }
        .await;
        self.record_rpc(res)
    }

    async fn stream_submit(
        &self,
        request: Request<Streaming<SubmitRequest>>,
    ) -> Result<Response<Self::StreamSubmitStream>, Status> {
        let res = async {
            let peer_ip = extract_client_ip(
                request.remote_addr(),
                request.metadata(),
                &self.trusted_proxies,
            );
            let auth = extract_credentials(request.metadata())?;
            let traceparent = extract_traceparent(request.metadata());

            // Enforce authentication and `http_bulk` authorization ONCE upfront before
            // reading stream items or spawning any per-item tasks.
            match &auth {
                GrpcAuth::Basic { username, password } => {
                    self.engine
                        .authorize_http_bulk(username, password, peer_ip)
                        .await
                        .map_err(gateway_error_to_status)?;
                }
                GrpcAuth::ApiKey(token) => {
                    self.engine
                        .authorize_http_bulk_with_api_key(token, peer_ip)
                        .await
                        .map_err(gateway_error_to_status)?;
                }
            }

            // Server-wide cap on concurrently open streams; the permit lives inside the
            // returned `ActiveAckStream` so it is released as soon as the stream is dropped.
            let stream_permit = Arc::clone(&self.stream_semaphore)
                .try_acquire_owned()
                .map_err(|_| {
                    Status::resource_exhausted("too many concurrent StreamSubmit streams")
                })?;

            let mut inbound = request.into_inner();
            let (ack_tx, ack_rx) =
                mpsc::channel::<Result<SubmitAck, Status>>(STREAM_ACK_CHANNEL_CAP);
            let engine = Arc::clone(&self.engine);
            let shutdown_token = self.shutdown_token.clone();
            let auth_arc = Arc::new(auth);
            let sem = Arc::new(Semaphore::new(self.stream_max_in_flight));
            let guard = ActiveStreamGuard::new(Arc::clone(&self.engine.telemetry));
            let idle_timeout = self.stream_idle_timeout;

            tokio::spawn(async move {
                loop {
                    let item = tokio::select! {
                        biased;
                        _ = ack_tx.closed() => break,
                        () = wait_stream_shutdown(&engine.cancel, &shutdown_token) => {
                            // `try_send` so a client that stopped reading cannot stall shutdown.
                            let _ = ack_tx.try_send(Err(Status::unavailable(
                                "gateway is shutting down",
                            )));
                            break;
                        }
                        item = tokio::time::timeout(idle_timeout, inbound.next()) => match item {
                            Ok(item) => item,
                            Err(_) => {
                                let _ = ack_tx.try_send(Err(Status::deadline_exceeded(
                                    "StreamSubmit idle timeout elapsed",
                                )));
                                break;
                            }
                        },
                    };
                    let Some(item) = item else {
                        break;
                    };
                    match item {
                        Ok(msg) => {
                            let permit = tokio::select! {
                                biased;
                                _ = ack_tx.closed() => break,
                                () = wait_stream_shutdown(&engine.cancel, &shutdown_token) => {
                                    let _ = ack_tx.try_send(Err(Status::unavailable(
                                        "gateway is shutting down",
                                    )));
                                    break;
                                }
                                res = Arc::clone(&sem).acquire_owned() => match res {
                                    Ok(p) => p,
                                    Err(_) => break,
                                },
                            };
                            let engine = Arc::clone(&engine);
                            let auth = Arc::clone(&auth_arc);
                            let tp = traceparent.clone();
                            let tx = ack_tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let ack =
                                    submit_to_ack(&engine, msg, &auth, None, peer_ip, tp).await;
                                let _ = tx.send(Ok(ack)).await;
                            });
                        }
                        Err(status) => {
                            engine
                                .telemetry
                                .grpc_errors_total
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = ack_tx.send(Err(status)).await;
                            break;
                        }
                    }
                }
            });

            Ok(Response::new(ActiveAckStream {
                inner: ReceiverStream::new(ack_rx),
                _guard: guard,
                _stream_permit: stream_permit,
            }))
        }
        .await;
        self.record_rpc(res)
    }

    async fn get_message_status(
        &self,
        request: Request<MessageStatusRequest>,
    ) -> Result<Response<MessageStatusResponse>, Status> {
        let res = async {
            let peer_ip = extract_client_ip(
                request.remote_addr(),
                request.metadata(),
                &self.trusted_proxies,
            );
            let auth = extract_credentials(request.metadata())?;
            let uid = self
                .authenticate_caller(&auth, Some("messages:read"), peer_ip)
                .await
                .map_err(gateway_error_to_status)?;

            let raw_id = request.into_inner().message_id;
            let msg_id = raw_id.trim();
            if msg_id.is_empty() {
                return Err(Status::invalid_argument("message_id must not be empty"));
            }

            let Some(info) = self
                .engine
                .get_message_status(Some(&uid), msg_id)
                .await
                .map_err(gateway_error_to_status)?
            else {
                return Err(Status::not_found(format!("message '{msg_id}' not found")));
            };

            Ok(Response::new(MessageStatusResponse {
                message_id: info.msg_id.to_string(),
                client_ref: info.client_ref.map(|s| s.into_string()),
                source_addr: info.source_addr.into_string(),
                dest_addr: info.dest_addr.into_string(),
                parts: u32::from(info.parts),
                status: info.status.into_string(),
                smpp_status: info.smpp_status.map(|s| s.into_string()),
                connector_id: info.connector_id.map(|s| s.into_string()),
                smsc_msg_id: info.smsc_msg_id.map(|s| s.into_string()),
                unit_rate_micros: info.unit_rate_micros,
                total_charge_micros: info.total_charge_micros,
                created_at_unix: info.created_at.timestamp(),
                dlr_status: info.dlr_status.map(|s| s.into_string()),
                dlr_err: info.dlr_err.map(|s| s.into_string()),
                dlr_received_at_unix: info.dlr_received_at.map(|dt| dt.timestamp()),
            }))
        }
        .await;
        self.record_rpc(res)
    }
}

/// Resolves when either `engine_cancel` or the server's `shutdown_token` is cancelled.
async fn wait_stream_shutdown(
    engine_cancel: &CancellationToken,
    shutdown_token: &CancellationToken,
) {
    tokio::select! {
        () = engine_cancel.cancelled() => {}
        () = shutdown_token.cancelled() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tonic::Code;

    fn meta_with(pairs: &[(&'static str, &str)]) -> MetadataMap {
        let mut map = MetadataMap::new();
        for (k, v) in pairs {
            map.append(*k, MetadataValue::try_from(*v).unwrap());
        }
        map
    }

    #[test]
    fn extract_client_ip_ignores_forwarded_headers_without_trusted_proxies() {
        let peer = Some(SocketAddr::from((Ipv4Addr::new(198, 51, 100, 7), 44321)));
        let meta = meta_with(&[
            ("x-forwarded-for", "203.0.113.9"),
            ("x-real-ip", "203.0.113.10"),
        ]);
        assert_eq!(
            extract_client_ip(peer, &meta, &[]),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
    }

    #[test]
    fn extract_client_ip_ignores_forwarded_headers_from_untrusted_peer() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(198, 51, 100, 7), 44321)));
        let meta = meta_with(&[
            ("x-forwarded-for", "203.0.113.9"),
            ("x-real-ip", "203.0.113.10"),
        ]);
        assert_eq!(
            extract_client_ip(peer, &meta, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
    }

    #[test]
    fn extract_client_ip_uses_rightmost_untrusted_xff_from_trusted_proxy() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 50000)));
        // Spoofed leftmost IP 1.2.3.4 must be ignored; 203.0.113.5 is the rightmost untrusted hop.
        let meta = meta_with(&[("x-forwarded-for", "1.2.3.4, 203.0.113.5, 10.0.0.1")]);
        assert_eq!(
            extract_client_ip(peer, &meta, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
    }

    #[test]
    fn extract_client_ip_handles_multiple_xff_headers_and_ipv4_mapped_v6_proxy() {
        let trusted: Vec<IpNet> = vec!["127.0.0.1/32".parse().unwrap()];
        let mapped_peer = Some(SocketAddr::from((
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001),
            12345,
        )));
        let meta = meta_with(&[
            ("x-forwarded-for", "1.1.1.1, 198.51.100.42"),
            ("x-forwarded-for", "127.0.0.1"),
        ]);
        assert_eq!(
            extract_client_ip(mapped_peer, &meta, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
        );
    }

    #[test]
    fn extract_client_ip_rejects_malformed_xff_without_falling_back_to_x_real_ip() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000)));

        // Malformed rightmost XFF must NOT skip left to spoofed 1.2.3.4 and must NOT fall back to x-real-ip.
        let meta = meta_with(&[
            ("x-forwarded-for", "1.2.3.4, not-an-ip"),
            ("x-real-ip", "198.51.100.88"),
        ]);
        assert_eq!(
            extract_client_ip(peer, &meta, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
        );

        // Malformed both -> falls back to proxy peer IP.
        let meta_bad = meta_with(&[
            ("x-forwarded-for", "1.2.3.4, not-an-ip"),
            ("x-real-ip", "also-bad"),
        ]);
        assert_eq!(
            extract_client_ip(peer, &meta_bad, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
        );
    }

    #[test]
    fn extract_client_ip_handles_obs_text_xff_ports_rightmost_real_ip_and_mapped_cidrs() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000)));

        // 1. Non-ASCII obs-text on the left of XFF must not drop proxy-appended IP or fall back to X-Real-IP.
        let mut raw_headers = tonic::codegen::http::HeaderMap::new();
        raw_headers.append(
            "x-forwarded-for",
            tonic::codegen::http::HeaderValue::from_bytes(b"\x80, 198.51.100.7").unwrap(),
        );
        raw_headers.append(
            "x-real-ip",
            tonic::codegen::http::HeaderValue::from_static("10.0.0.99"),
        );
        let obs_meta = MetadataMap::from_headers(raw_headers);
        assert_eq!(
            extract_client_ip(peer, &obs_meta, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );

        // 2. Bracketed IPv6 and :port suffixes parse cleanly.
        for (raw, expected) in [
            (
                "[2001:db8::1]:443",
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ),
            ("[2001:db8::1]", "2001:db8::1".parse::<IpAddr>().unwrap()),
            (
                "203.0.113.5:54321",
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            ),
        ] {
            let meta = meta_with(&[("x-forwarded-for", raw)]);
            assert_eq!(
                extract_client_ip(peer, &meta, &trusted),
                Some(expected),
                "failed to parse XFF token {raw}"
            );
        }

        // 3. Multiple X-Real-IP headers with no XFF -> rightmost X-Real-IP wins.
        let multi_real = meta_with(&[("x-real-ip", "1.2.3.4"), ("x-real-ip", "198.51.100.77")]);
        assert_eq!(
            extract_client_ip(peer, &multi_real, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );

        // 4. IPv4-mapped IPv6 CIDR in trusted_proxies matches both mapped and IPv4 peers/hops.
        let mapped_trusted: Vec<IpNet> = vec!["::ffff:10.0.0.0/104".parse().unwrap()];
        let mapped_peer = Some(SocketAddr::from((
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0005),
            50000,
        )));
        let mapped_meta = meta_with(&[("x-forwarded-for", "198.51.100.42, 10.0.0.9")]);
        assert_eq!(
            extract_client_ip(mapped_peer, &mapped_meta, &mapped_trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
        );
        assert_eq!(
            extract_client_ip(peer, &mapped_meta, &mapped_trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
        );
    }

    #[test]
    fn extract_client_ip_returns_none_when_remote_addr_missing() {
        let trusted: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap()];
        let meta = meta_with(&[("x-forwarded-for", "203.0.113.5")]);
        assert_eq!(extract_client_ip(None, &meta, &trusted), None);
    }

    #[test]
    fn extract_credentials_supports_basic_bearer_and_headers_and_rejects_invalid() {
        let b64 = BASE64_STANDARD.encode("alice:s3cr3t:with:colons");
        let meta = meta_with(&[("authorization", &format!("Basic {b64}"))]);
        assert_eq!(
            extract_credentials(&meta).unwrap(),
            GrpcAuth::Basic {
                username: "alice".to_owned(),
                password: "s3cr3t:with:colons".to_owned(),
            }
        );

        let api_key = "smsg_live_0123456789ab_0123456789abcdef0123456789abcdef0123456789abcdef";
        let meta_bearer = meta_with(&[("authorization", &format!("Bearer {api_key}"))]);
        assert_eq!(
            extract_credentials(&meta_bearer).unwrap(),
            GrpcAuth::ApiKey(api_key.to_owned())
        );

        let meta_hdr = meta_with(&[("x-username", "bob"), ("x-password", "pw")]);
        assert_eq!(
            extract_credentials(&meta_hdr).unwrap(),
            GrpcAuth::Basic {
                username: "bob".to_owned(),
                password: "pw".to_owned(),
            }
        );

        let meta_smsg_hdr = meta_with(&[("x-smsg-username", "carol"), ("x-smsg-password", "pw2")]);
        assert_eq!(
            extract_credentials(&meta_smsg_hdr).unwrap(),
            GrpcAuth::Basic {
                username: "carol".to_owned(),
                password: "pw2".to_owned(),
            }
        );

        assert_eq!(
            extract_credentials(&MetadataMap::new()).unwrap_err().code(),
            Code::Unauthenticated
        );

        let bad_bearer = meta_with(&[("authorization", "Bearer tok")]);
        assert_eq!(
            extract_credentials(&bad_bearer).unwrap_err().code(),
            Code::Unauthenticated
        );

        let bad_scheme = meta_with(&[("authorization", "Digest abc")]);
        assert_eq!(
            extract_credentials(&bad_scheme).unwrap_err().code(),
            Code::Unauthenticated
        );
    }

    #[test]
    fn map_submit_request_maps_enums_idempotency_and_raw_content() {
        let req = SubmitRequest {
            client_ref: "ref-42".to_owned(),
            to: "628123456".to_owned(),
            from: Some("ACME".to_owned()),
            content: None,
            raw_content: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            coding: Some(4),
            priority: Some(2),
            validity_period_mins: Some(90),
            dlr_method: DlrMethod::Post as i32,
            custom_tlvs: vec![
                CustomTlvProto {
                    tag: 0x1400,
                    value_type: ProtoTlvValueType::OctetString as i32,
                    value: vec![1, 2, 3],
                },
                CustomTlvProto {
                    tag: 0x1401,
                    value_type: ProtoTlvValueType::Uint16 as i32,
                    value: vec![0, 42],
                },
            ],
            idempotency_key: Some("idem-key-123".to_owned()),
            ..Default::default()
        };
        let auth = GrpcAuth::Basic {
            username: "alice".to_owned(),
            password: "secret".to_owned(),
        };
        let mapped = map_submit_request(req, &auth, None, None).unwrap();
        assert_eq!(
            mapped.raw_short_message,
            Some(Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]))
        );
        assert_eq!(mapped.validity_period.as_deref(), Some("90"));
        assert_eq!(mapped.coding, Some(4));
        assert_eq!(mapped.priority, Some(2));
        assert_eq!(mapped.dlr_method, Some(HttpMethod::Post));
        assert_eq!(mapped.custom_tlvs.len(), 2);
        assert_eq!(
            mapped.custom_tlvs[0].value_type,
            CoreTlvValueType::OctetString
        );
        assert_eq!(mapped.custom_tlvs[1].value_type, CoreTlvValueType::Int2);
        assert_eq!(mapped.idempotency_key.as_deref(), Some("idem-key-123"));
        assert_eq!(mapped.client_ref.as_deref(), Some("ref-42"));
        assert_eq!(mapped.source_connector.as_deref(), Some("grpc"));
    }

    #[test]
    fn parse_proto_enums_rejects_unspecified_tlv_and_unknown_values() {
        assert_eq!(
            parse_dlr_method(DlrMethod::Unspecified as i32).unwrap(),
            None
        );
        assert_eq!(
            parse_dlr_method(DlrMethod::Get as i32).unwrap(),
            Some(HttpMethod::Get)
        );
        assert_eq!(
            parse_dlr_method(DlrMethod::Post as i32).unwrap(),
            Some(HttpMethod::Post)
        );
        assert!(parse_dlr_method(99).is_err());

        assert!(parse_tlv_value_type(ProtoTlvValueType::Unspecified as i32).is_err());
        assert!(parse_tlv_value_type(99).is_err());
        assert_eq!(
            parse_tlv_value_type(ProtoTlvValueType::OctetString as i32).unwrap(),
            CoreTlvValueType::OctetString
        );
        assert_eq!(
            parse_tlv_value_type(ProtoTlvValueType::COctetString as i32).unwrap(),
            CoreTlvValueType::COctetString
        );
        assert_eq!(
            parse_tlv_value_type(ProtoTlvValueType::Uint8 as i32).unwrap(),
            CoreTlvValueType::Int1
        );
        assert_eq!(
            parse_tlv_value_type(ProtoTlvValueType::Uint16 as i32).unwrap(),
            CoreTlvValueType::Int2
        );
        assert_eq!(
            parse_tlv_value_type(ProtoTlvValueType::Uint32 as i32).unwrap(),
            CoreTlvValueType::Int4
        );
    }

    #[test]
    fn gateway_error_to_status_maps_codes_accurately() {
        assert_eq!(
            gateway_error_to_status(GatewayError::Authentication("bad".into())).code(),
            Code::Unauthenticated
        );
        assert_eq!(
            gateway_error_to_status(GatewayError::Authorization("denied".into())).code(),
            Code::PermissionDenied
        );
        assert_eq!(
            gateway_error_to_status(GatewayError::ThroughputExceeded).code(),
            Code::ResourceExhausted
        );
        assert_eq!(
            gateway_error_to_status(GatewayError::QueueFull("pending=100, max=100".into())).code(),
            Code::ResourceExhausted
        );
        assert_eq!(
            gateway_error_to_status(GatewayError::RouteNotFound).code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            gateway_error_to_status(GatewayError::Validation("bad".into())).code(),
            Code::InvalidArgument
        );
        assert_eq!(
            gateway_error_to_status(GatewayError::InterceptorUnavailable("down".into())).code(),
            Code::Unavailable
        );
        assert_eq!(
            gateway_error_to_status(GatewayError::Internal("boom".into())).code(),
            Code::Internal
        );
    }
}
