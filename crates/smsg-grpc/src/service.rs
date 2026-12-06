use std::net::IpAddr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use compact_str::CompactString;
use futures_util::stream::{self, StreamExt};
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

const BATCH_CONCURRENCY: usize = 64;
const STREAM_MAX_IN_FLIGHT: usize = 256;
const STREAM_ACK_CHANNEL_CAP: usize = 512;

/// gRPC v2 service implementation backed by [`GatewayEngine`].
#[derive(Clone)]
pub struct SmsgGatewayService {
    engine: Arc<GatewayEngine>,
}

impl SmsgGatewayService {
    pub fn new(engine: Arc<GatewayEngine>) -> Self {
        Self { engine }
    }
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
        GatewayError::ThroughputExceeded => Status::resource_exhausted(msg),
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
            message: "Jasmin/PONG".to_owned(),
        }))
    }

    async fn get_balance(
        &self,
        request: Request<BalanceRequest>,
    ) -> Result<Response<BalanceResponse>, Status> {
        let peer_ip = request.remote_addr().map(|a| a.ip());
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
        let peer_ip = request.remote_addr().map(|a| a.ip());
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
        let peer_ip = request.remote_addr().map(|a| a.ip());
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
        let peer_ip = request.remote_addr().map(|a| a.ip());
        let (username, password) = extract_credentials(request.metadata())?;
        let traceparent = extract_traceparent(request.metadata());
        let messages = request.into_inner().messages;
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
            .buffer_unordered(BATCH_CONCURRENCY)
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
        let peer_ip = request.remote_addr().map(|a| a.ip());
        let (username, password) = extract_credentials(request.metadata())?;
        let traceparent = extract_traceparent(request.metadata());
        let mut inbound = request.into_inner();

        let (ack_tx, ack_rx) = mpsc::channel::<Result<SubmitAck, Status>>(STREAM_ACK_CHANNEL_CAP);
        let engine = Arc::clone(&self.engine);
        let user_arc: Arc<str> = Arc::from(username);
        let pass_arc: Arc<str> = Arc::from(password);
        let sem = Arc::new(Semaphore::new(STREAM_MAX_IN_FLIGHT));

        tokio::spawn(async move {
            while let Some(item) = inbound.next().await {
                match item {
                    Ok(msg) => {
                        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                            break;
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
