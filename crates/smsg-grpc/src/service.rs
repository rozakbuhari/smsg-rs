use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use compact_str::CompactString;
use futures_util::stream::{self, StreamExt};
use ipnet::IpNet;
use smsg_core::{
    CustomTlv, GatewayError, HttpMethod, Money, TRACEPARENT_HEADER, TlvValueType, smpp_status,
};
use smsg_engine::{GatewayEngine, MtSource, MtSubmitRequest};
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::{Request, Response, Status, Streaming};

use crate::proto::smsg_gateway_server::SmsgGateway;
use crate::proto::{
    BalanceRequest, BalanceResponse, CustomTlvProto, PingRequest, PingResponse, RateRequest,
    RateResponse, SubmitAck, SubmitBatchRequest, SubmitBatchResponse, SubmitRequest,
    SubmitResponse,
};

/// Default maximum number of messages accepted in a single `SubmitBatch` request.
pub const MAX_GRPC_BATCH_SIZE: usize = 10_000;
/// Default concurrency for processing items inside a `SubmitBatch` request.
pub const DEFAULT_BATCH_CONCURRENCY: usize = 64;
/// Default maximum concurrent in-flight submissions per `StreamSubmit` stream.
pub const DEFAULT_STREAM_MAX_IN_FLIGHT: usize = 256;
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
}

impl Default for SmsgGatewayServiceConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            max_batch_size: MAX_GRPC_BATCH_SIZE,
            stream_max_in_flight: DEFAULT_STREAM_MAX_IN_FLIGHT,
        }
    }
}

/// gRPC v2 service implementation backed by [`GatewayEngine`].
#[derive(Clone)]
pub struct SmsgGatewayService {
    engine: Arc<GatewayEngine>,
    trusted_proxies: Arc<[IpNet]>,
    max_batch_size: usize,
    stream_max_in_flight: usize,
}

impl SmsgGatewayService {
    pub fn new(engine: Arc<GatewayEngine>) -> Self {
        Self::with_config(engine, SmsgGatewayServiceConfig::default())
    }

    pub fn with_config(engine: Arc<GatewayEngine>, cfg: SmsgGatewayServiceConfig) -> Self {
        Self {
            engine,
            trusted_proxies: Arc::from(cfg.trusted_proxies),
            max_batch_size: cfg.max_batch_size,
            stream_max_in_flight: cfg.stream_max_in_flight.max(1),
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    let canonical = canonical_ip(ip);
    trusted_proxies
        .iter()
        .any(|net| net.contains(&ip) || net.contains(&canonical))
}

/// Extracts the effective client IP for a gRPC request.
///
/// Only honors `x-forwarded-for` (rightmost untrusted hop) and `x-real-ip` metadata when
/// `remote_addr` belongs to one of `trusted_proxies`; otherwise returns `remote_addr`'s IP.
pub fn extract_client_ip(
    remote_addr: Option<SocketAddr>,
    metadata: &MetadataMap,
    trusted_proxies: &[IpNet],
) -> Option<IpAddr> {
    let peer = remote_addr?.ip();
    let canonical_peer = canonical_ip(peer);

    if trusted_proxies.is_empty() || !is_trusted_proxy(peer, trusted_proxies) {
        return Some(canonical_peer);
    }

    // Collect `x-forwarded-for` entries across potentially repeated headers in wire order.
    let mut xff_tokens: Vec<&str> = Vec::new();
    let mut xff_malformed = false;
    for val in metadata.get_all("x-forwarded-for") {
        let Ok(raw) = val.to_str() else {
            xff_malformed = true;
            break;
        };
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                xff_tokens.push(trimmed);
            }
        }
    }

    if !xff_malformed && !xff_tokens.is_empty() {
        let mut last_valid: Option<IpAddr> = None;
        let mut hit_invalid = false;
        for token in xff_tokens.into_iter().rev() {
            let Ok(ip) = token.parse::<IpAddr>() else {
                hit_invalid = true;
                break;
            };
            let cip = canonical_ip(ip);
            last_valid = Some(cip);
            if !is_trusted_proxy(ip, trusted_proxies) {
                return Some(cip);
            }
        }
        if !hit_invalid && let Some(ip) = last_valid {
            return Some(ip);
        }
    }

    if let Some(real_ip_val) = metadata.get("x-real-ip")
        && let Ok(raw) = real_ip_val.to_str()
        && let Ok(ip) = raw.trim().parse::<IpAddr>()
    {
        return Some(canonical_ip(ip));
    }

    Some(canonical_peer)
}

/// Extracts `(username, password)` from either:
/// - `authorization: Basic <base64(username:password)>`
/// - `x-username` + `x-password` gRPC metadata headers
fn extract_credentials(metadata: &MetadataMap) -> Result<(String, String), Status> {
    if let Some(auth_val) = metadata.get("authorization") {
        let raw = auth_val
            .to_str()
            .map_err(|_| Status::unauthenticated("malformed authorization metadata"))?;
        let b64 = raw
            .strip_prefix("Basic ")
            .or_else(|| raw.strip_prefix("basic "))
            .ok_or_else(|| Status::unauthenticated("unsupported authorization scheme"))?
            .trim();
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
        return Ok((user.to_owned(), pass.to_owned()));
    }

    let username = metadata
        .get("x-username")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Status::unauthenticated(
                "missing credentials (use authorization or x-username/x-password)",
            )
        })?;

    let password = metadata
        .get("x-password")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Status::unauthenticated("missing x-password metadata"))?;

    Ok((username.to_owned(), password.to_owned()))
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
        GatewayError::InterceptorUnavailable(_) => Status::unavailable(msg),
        GatewayError::Internal(_) => Status::internal(msg),
    }
}

fn parse_dlr_method(val: &str) -> Result<HttpMethod, GatewayError> {
    if val.eq_ignore_ascii_case("GET") {
        Ok(HttpMethod::Get)
    } else if val.eq_ignore_ascii_case("POST") {
        Ok(HttpMethod::Post)
    } else {
        Err(GatewayError::Validation(format!(
            "invalid dlr_method '{val}': expected 'GET' or 'POST'"
        )))
    }
}

fn parse_tlv_value_type(raw: &str) -> Result<TlvValueType, GatewayError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "int1" | "uint1" | "u8" => Ok(TlvValueType::Int1),
        "int2" | "uint2" | "u16" => Ok(TlvValueType::Int2),
        "int4" | "uint4" | "u32" => Ok(TlvValueType::Int4),
        "int8" | "uint8" | "u64" => Ok(TlvValueType::Int8),
        "octetstring" | "octet_string" | "bytes" => Ok(TlvValueType::OctetString),
        "coctetstring" | "c_octet_string" | "string" => Ok(TlvValueType::COctetString),
        other => Err(GatewayError::Validation(format!(
            "invalid custom_tlv value_type '{other}'"
        ))),
    }
}

fn map_custom_tlv(tlv: CustomTlvProto) -> Result<CustomTlv, GatewayError> {
    let tag = u16::try_from(tlv.tag).map_err(|_| {
        GatewayError::Validation(format!("custom_tlv tag {} out of u16 range", tlv.tag))
    })?;
    let value_type = parse_tlv_value_type(&tlv.value_type)?;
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

fn map_submit_request(
    req: SubmitRequest,
    username: &str,
    password: &str,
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

    let dlr_method = req
        .dlr_method
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(parse_dlr_method)
        .transpose()?;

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

    let client_ref = (!req.client_ref.is_empty()).then(|| CompactString::from(req.client_ref));

    Ok(MtSubmitRequest {
        username: CompactString::from(username),
        password: Some(CompactString::from(password)),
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
        ..Default::default()
    })
}

fn map_rate_request(
    req: RateRequest,
    username: &str,
    password: &str,
    peer_ip: Option<IpAddr>,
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

    let tags = req
        .tags
        .into_iter()
        .filter(|t| !t.is_empty())
        .map(CompactString::from)
        .collect();

    Ok(MtSubmitRequest {
        username: CompactString::from(username),
        password: Some(CompactString::from(password)),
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
        ..Default::default()
    })
}

async fn submit_to_ack(
    engine: &GatewayEngine,
    req: SubmitRequest,
    username: &str,
    password: &str,
    peer_ip: Option<IpAddr>,
    traceparent: Option<String>,
) -> SubmitAck {
    let client_ref = req.client_ref.clone();
    let mt_req = match map_submit_request(req, username, password, peer_ip, traceparent) {
        Ok(r) => r,
        Err(err) => {
            return SubmitAck {
                client_ref,
                ok: false,
                message_id: String::new(),
                parts: 0,
                error: err.to_string(),
                smpp_status: err.smpp_status(),
            };
        }
    };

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
            }
        }
        Err(err) => SubmitAck {
            client_ref,
            ok: false,
            message_id: String::new(),
            parts: 0,
            error: err.to_string(),
            smpp_status: err.smpp_status(),
        },
    }
}

#[tonic::async_trait]
impl SmsgGateway for SmsgGatewayService {
    type StreamSubmitStream = ReceiverStream<Result<SubmitAck, Status>>;

    async fn ping(&self, _request: Request<PingRequest>) -> Result<Response<PingResponse>, Status> {
        Ok(Response::new(PingResponse {
            message: "smsg-rs/PONG".to_owned(),
        }))
    }

    async fn get_balance(
        &self,
        request: Request<BalanceRequest>,
    ) -> Result<Response<BalanceResponse>, Status> {
        let peer_ip = extract_client_ip(
            request.remote_addr(),
            request.metadata(),
            &self.trusted_proxies,
        );
        let (username, password) = extract_credentials(request.metadata())?;
        let res = self
            .engine
            .get_balance(&username, &password, peer_ip)
            .await
            .map_err(gateway_error_to_status)?;

        Ok(Response::new(BalanceResponse {
            balance: res.balance.map(Money::to_f64),
            sms_count: res.sms_count,
        }))
    }

    async fn check_rate(
        &self,
        request: Request<RateRequest>,
    ) -> Result<Response<RateResponse>, Status> {
        let peer_ip = extract_client_ip(
            request.remote_addr(),
            request.metadata(),
            &self.trusted_proxies,
        );
        let (username, password) = extract_credentials(request.metadata())?;
        let mt_req = map_rate_request(request.into_inner(), &username, &password, peer_ip)
            .map_err(gateway_error_to_status)?;
        let res = self
            .engine
            .check_rate(mt_req)
            .await
            .map_err(gateway_error_to_status)?;

        Ok(Response::new(RateResponse {
            unit_rate: res.unit_rate.to_f64(),
            submit_sm_count: res.submit_sm_count as u32,
        }))
    }

    async fn submit(
        &self,
        request: Request<SubmitRequest>,
    ) -> Result<Response<SubmitResponse>, Status> {
        let peer_ip = extract_client_ip(
            request.remote_addr(),
            request.metadata(),
            &self.trusted_proxies,
        );
        let (username, password) = extract_credentials(request.metadata())?;
        let traceparent = extract_traceparent(request.metadata());
        let mt_req = map_submit_request(
            request.into_inner(),
            &username,
            &password,
            peer_ip,
            traceparent,
        )
        .map_err(gateway_error_to_status)?;
        let res = self
            .engine
            .submit_mt(MtSource::Http, mt_req)
            .await
            .map_err(gateway_error_to_status)?;

        let message_id = res
            .custom_message_id
            .map(|s| s.into_string())
            .unwrap_or_else(|| res.msg_id.to_string());

        let mut resp = Response::new(SubmitResponse {
            message_id,
            parts: res.parts as u32,
            unit_rate: res.unit_rate.to_f64(),
        });
        if let Some(tp) = res.traceparent.as_deref()
            && let Ok(val) = MetadataValue::try_from(tp)
        {
            resp.metadata_mut().insert(TRACEPARENT_HEADER, val);
        }
        Ok(resp)
    }

    async fn submit_batch(
        &self,
        request: Request<SubmitBatchRequest>,
    ) -> Result<Response<SubmitBatchResponse>, Status> {
        let peer_ip = extract_client_ip(
            request.remote_addr(),
            request.metadata(),
            &self.trusted_proxies,
        );
        let (username, password) = extract_credentials(request.metadata())?;
        let traceparent = extract_traceparent(request.metadata());

        // Enforce authentication and `http_bulk` authorization ONCE upfront before
        // iterating items or spawning any work.
        self.engine
            .authorize_http_bulk(&username, &password, peer_ip)
            .await
            .map_err(gateway_error_to_status)?;

        let messages = request.into_inner().messages;
        if messages.len() > self.max_batch_size {
            return Err(Status::invalid_argument(format!(
                "batch size {} exceeds maximum allowed ({})",
                messages.len(),
                self.max_batch_size
            )));
        }

        let engine = Arc::clone(&self.engine);
        let user_arc: Arc<str> = Arc::from(username);
        let pass_arc: Arc<str> = Arc::from(password);

        let results: Vec<SubmitAck> = stream::iter(messages)
            .map(|msg| {
                let engine = Arc::clone(&engine);
                let user = Arc::clone(&user_arc);
                let pass = Arc::clone(&pass_arc);
                let tp = traceparent.clone();
                async move { submit_to_ack(&engine, msg, &user, &pass, peer_ip, tp).await }
            })
            .buffer_unordered(DEFAULT_BATCH_CONCURRENCY)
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

    async fn stream_submit(
        &self,
        request: Request<Streaming<SubmitRequest>>,
    ) -> Result<Response<Self::StreamSubmitStream>, Status> {
        let peer_ip = extract_client_ip(
            request.remote_addr(),
            request.metadata(),
            &self.trusted_proxies,
        );
        let (username, password) = extract_credentials(request.metadata())?;
        let traceparent = extract_traceparent(request.metadata());

        // Enforce authentication and `http_bulk` authorization ONCE upfront before
        // reading stream items or spawning any per-item tasks.
        self.engine
            .authorize_http_bulk(&username, &password, peer_ip)
            .await
            .map_err(gateway_error_to_status)?;

        let mut inbound = request.into_inner();
        let (ack_tx, ack_rx) = mpsc::channel::<Result<SubmitAck, Status>>(STREAM_ACK_CHANNEL_CAP);
        let engine = Arc::clone(&self.engine);
        let user_arc: Arc<str> = Arc::from(username);
        let pass_arc: Arc<str> = Arc::from(password);
        let sem = Arc::new(Semaphore::new(self.stream_max_in_flight));

        tokio::spawn(async move {
            loop {
                let item = tokio::select! {
                    biased;
                    _ = ack_tx.closed() => break,
                    item = inbound.next() => item,
                };
                let Some(item) = item else {
                    break;
                };
                match item {
                    Ok(msg) => {
                        let permit = tokio::select! {
                            biased;
                            _ = ack_tx.closed() => break,
                            res = Arc::clone(&sem).acquire_owned() => match res {
                                Ok(p) => p,
                                Err(_) => break,
                            },
                        };
                        let engine = Arc::clone(&engine);
                        let user = Arc::clone(&user_arc);
                        let pass = Arc::clone(&pass_arc);
                        let tp = traceparent.clone();
                        let tx = ack_tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let ack = submit_to_ack(&engine, msg, &user, &pass, peer_ip, tp).await;
                            let _ = tx.send(Ok(ack)).await;
                        });
                    }
                    Err(status) => {
                        let _ = ack_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(ack_rx)))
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
    fn extract_client_ip_falls_back_to_x_real_ip_and_rejects_malformed_xff() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000)));

        // Malformed rightmost XFF must NOT skip left to spoofed 1.2.3.4; falls back to x-real-ip.
        let meta = meta_with(&[
            ("x-forwarded-for", "1.2.3.4, not-an-ip"),
            ("x-real-ip", "198.51.100.88"),
        ]);
        assert_eq!(
            extract_client_ip(peer, &meta, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)))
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
    fn extract_client_ip_returns_none_when_remote_addr_missing() {
        let trusted: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap()];
        let meta = meta_with(&[("x-forwarded-for", "203.0.113.5")]);
        assert_eq!(extract_client_ip(None, &meta, &trusted), None);
    }

    #[test]
    fn extract_credentials_supports_basic_and_headers_and_rejects_invalid() {
        let b64 = BASE64_STANDARD.encode("alice:s3cr3t:with:colons");
        let meta = meta_with(&[("authorization", &format!("Basic {b64}"))]);
        assert_eq!(
            extract_credentials(&meta).unwrap(),
            ("alice".to_owned(), "s3cr3t:with:colons".to_owned())
        );

        let meta_hdr = meta_with(&[("x-username", "bob"), ("x-password", "pw")]);
        assert_eq!(
            extract_credentials(&meta_hdr).unwrap(),
            ("bob".to_owned(), "pw".to_owned())
        );

        assert_eq!(
            extract_credentials(&MetadataMap::new()).unwrap_err().code(),
            Code::Unauthenticated
        );
        let bad_scheme = meta_with(&[("authorization", "Bearer tok")]);
        assert_eq!(
            extract_credentials(&bad_scheme).unwrap_err().code(),
            Code::Unauthenticated
        );
    }

    #[test]
    fn map_submit_request_maps_raw_content_and_validity_period_mins() {
        let req = SubmitRequest {
            client_ref: "ref-42".to_owned(),
            to: "628123456".to_owned(),
            from: Some("ACME".to_owned()),
            content: None,
            raw_content: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            coding: Some(4),
            priority: Some(2),
            validity_period_mins: Some(90),
            ..Default::default()
        };
        let mapped = map_submit_request(req, "alice", "secret", None, None).unwrap();
        assert_eq!(
            mapped.raw_short_message,
            Some(Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]))
        );
        assert_eq!(mapped.validity_period.as_deref(), Some("90"));
        assert_eq!(mapped.coding, Some(4));
        assert_eq!(mapped.priority, Some(2));
        assert_eq!(mapped.client_ref.as_deref(), Some("ref-42"));
        assert_eq!(mapped.source_connector.as_deref(), Some("grpc"));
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
