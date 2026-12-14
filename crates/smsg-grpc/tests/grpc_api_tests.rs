use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::Stream;
use smsg_core::{Cid, Gid, Group, Money, PasswordHash, SmppClientConfig, Uid, User};
use smsg_engine::{CdrConfig, EngineConfig, GatewayEngine};
use smsg_grpc::proto::smsg_gateway_client::SmsgGatewayClient;
use smsg_grpc::proto::{
    BalanceRequest, CustomTlvProto, DlrMethod, MessageStatusRequest, PingRequest, RateRequest,
    SubmitBatchRequest, SubmitRequest, TlvValueType,
};
use smsg_grpc::{
    GrpcServerConfig, GrpcTlsConfig, ReloadableGrpcTls, bind_reuseport_listener,
    serve_grpc_listener, serve_grpc_listener_with_config,
};
use smsg_router::{FilterDef, MtRoute, MtRouteKind};
use smsg_store::{CdrStore, ConfigStore, MtRouteRecord, SubmitLogQuery};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};
use tonic::{Code, Request};

#[derive(Debug, Clone)]
struct CapturedSubmitSm {
    validity_period: String,
    data_coding: u8,
    short_message: Vec<u8>,
}

fn read_cstr(buf: &[u8], offset: &mut usize) -> Option<String> {
    let rel = buf.get(*offset..)?.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&buf[*offset..*offset + rel]).into_owned();
    *offset += rel + 1;
    Some(s)
}

fn parse_submit_sm_body(body: &[u8]) -> Option<CapturedSubmitSm> {
    let mut off = 0usize;
    let _service_type = read_cstr(body, &mut off)?;
    off += 2; // source_addr_ton, source_addr_npi
    let _source_addr = read_cstr(body, &mut off)?;
    off += 2; // dest_addr_ton, dest_addr_npi
    let _dest_addr = read_cstr(body, &mut off)?;
    off += 3; // esm_class, protocol_id, priority_flag
    let _schedule_delivery_time = read_cstr(body, &mut off)?;
    let validity_period = read_cstr(body, &mut off)?;
    let _registered_delivery = *body.get(off)?;
    let _replace_if_present = *body.get(off + 1)?;
    let data_coding = *body.get(off + 2)?;
    let _sm_default_msg_id = *body.get(off + 3)?;
    let sm_length = *body.get(off + 4)? as usize;
    off += 5;
    let short_message = body.get(off..off + sm_length)?.to_vec();
    Some(CapturedSubmitSm {
        validity_period,
        data_coding,
        short_message,
    })
}

/// Minimal mock SMPP v3.4 SMSC responder that also records received `SubmitSm` PDUs.
async fn spawn_mock_smsc() -> (u16, CancellationToken, Arc<Mutex<Vec<CapturedSubmitSm>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind smsc");
    let port = listener.local_addr().unwrap().port();
    let cancel = CancellationToken::new();
    let accept_cancel = cancel.clone();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break };
                    let _ = stream.set_nodelay(true);
                    let cap = Arc::clone(&captured_bg);
                    tokio::spawn(async move {
                        let mut len_buf = [0u8; 4];
                        let mut msg_seq = 1u64;
                        loop {
                            if stream.read_exact(&mut len_buf).await.is_err() {
                                break;
                            }
                            let cmd_len = u32::from_be_bytes(len_buf) as usize;
                            if !(16..=65536).contains(&cmd_len) {
                                break;
                            }
                            let mut rest = vec![0u8; cmd_len - 4];
                            if stream.read_exact(&mut rest).await.is_err() {
                                break;
                            }
                            let cmd_id = u32::from_be_bytes(rest[0..4].try_into().unwrap());
                            let seq = u32::from_be_bytes(rest[8..12].try_into().unwrap());

                            let mut out = Vec::with_capacity(32);
                            match cmd_id {
                                0x0000_0009 => {
                                    // BindTransceiver -> BindTransceiverResp ("mock\0")
                                    let body = b"mock\0";
                                    out.extend_from_slice(&((16 + body.len()) as u32).to_be_bytes());
                                    out.extend_from_slice(&0x8000_0009u32.to_be_bytes());
                                    out.extend_from_slice(&0u32.to_be_bytes());
                                    out.extend_from_slice(&seq.to_be_bytes());
                                    out.extend_from_slice(body);
                                }
                                0x0000_0004 => {
                                    // SubmitSm -> capture body and return SubmitSmResp
                                    if let Some(parsed) = parse_submit_sm_body(&rest[12..]) {
                                        cap.lock().await.push(parsed);
                                    }
                                    let id = format!("{msg_seq:x}\0");
                                    msg_seq += 1;
                                    out.extend_from_slice(&((16 + id.len()) as u32).to_be_bytes());
                                    out.extend_from_slice(&0x8000_0004u32.to_be_bytes());
                                    out.extend_from_slice(&0u32.to_be_bytes());
                                    out.extend_from_slice(&seq.to_be_bytes());
                                    out.extend_from_slice(id.as_bytes());
                                }
                                0x0000_0015 => {
                                    // EnquireLink -> EnquireLinkResp
                                    out.extend_from_slice(&16u32.to_be_bytes());
                                    out.extend_from_slice(&0x8000_0015u32.to_be_bytes());
                                    out.extend_from_slice(&0u32.to_be_bytes());
                                    out.extend_from_slice(&seq.to_be_bytes());
                                }
                                0x0000_0006 => {
                                    // Unbind -> UnbindResp
                                    out.extend_from_slice(&16u32.to_be_bytes());
                                    out.extend_from_slice(&0x8000_0006u32.to_be_bytes());
                                    out.extend_from_slice(&0u32.to_be_bytes());
                                    out.extend_from_slice(&seq.to_be_bytes());
                                    let _ = stream.write_all(&out).await;
                                    break;
                                }
                                _ => continue,
                            }
                            if stream.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    (port, cancel, captured)
}

struct TestHarness {
    _dir: TempDir,
    engine: Arc<GatewayEngine>,
    addr: SocketAddr,
    grpc_cancel: CancellationToken,
    smsc_cancel: CancellationToken,
    server_task: tokio::task::JoinHandle<()>,
    captured_submits: Arc<Mutex<Vec<CapturedSubmitSm>>>,
}

impl TestHarness {
    async fn start() -> Self {
        Self::start_with_configs(EngineConfig::default(), None).await
    }

    async fn start_with_config(cfg: EngineConfig) -> Self {
        Self::start_with_configs(cfg, None).await
    }

    async fn start_with_grpc_config(grpc_cfg: GrpcServerConfig) -> Self {
        Self::start_with_configs(EngineConfig::default(), Some(grpc_cfg)).await
    }

    async fn start_with_configs(cfg: EngineConfig, grpc_cfg: Option<GrpcServerConfig>) -> Self {
        let (smsc_port, smsc_cancel, captured_submits) = spawn_mock_smsc().await;
        let dir = TempDir::new().expect("tempdir");
        let engine = GatewayEngine::open(dir.path(), cfg)
            .await
            .expect("open engine");

        let gid = Gid::new("grp1").unwrap();
        let cid = Cid::new("smpp01").unwrap();

        engine
            .config_store
            .upsert_group(&Group::new(gid.clone()))
            .await
            .unwrap();

        // `alice`: full bulk + hex permissions.
        let mut alice = User::new(
            Uid::new("usr1").unwrap(),
            gid.clone(),
            "alice",
            PasswordHash::from_legacy_md5_plain("secret123"),
        );
        alice.mt.authorizations.http_bulk = true;
        alice.mt.authorizations.set_hex_content = true;
        alice.mt.quotas.balance = Some(Money::from_f64_rounded(1000.0));
        alice.mt.quotas.submit_sm_count = Some(10_000);
        engine.config_store.upsert_user(&alice).await.unwrap();

        // `nobulk`: default `http_bulk = false`.
        let mut nobulk = User::new(
            Uid::new("usr2").unwrap(),
            gid.clone(),
            "nobulk",
            PasswordHash::from_legacy_md5_plain("secret123"),
        );
        nobulk.mt.authorizations.http_bulk = false;
        nobulk.mt.quotas.balance = Some(Money::from_f64_rounded(1000.0));
        nobulk.mt.quotas.submit_sm_count = Some(10_000);
        engine.config_store.upsert_user(&nobulk).await.unwrap();

        // `nohex`: `set_hex_content = false`.
        let mut nohex = User::new(
            Uid::new("usr3").unwrap(),
            gid,
            "nohex",
            PasswordHash::from_legacy_md5_plain("secret123"),
        );
        nohex.mt.authorizations.http_bulk = true;
        nohex.mt.authorizations.set_hex_content = false;
        nohex.mt.quotas.balance = Some(Money::from_f64_rounded(1000.0));
        nohex.mt.quotas.submit_sm_count = Some(10_000);
        engine.config_store.upsert_user(&nohex).await.unwrap();

        let mut smpp_cfg = SmppClientConfig::new(cid.clone(), "127.0.0.1", smsc_port);
        smpp_cfg.enabled = true;
        engine
            .config_store
            .upsert_smpp_connector(&smpp_cfg)
            .await
            .unwrap();

        // Only route numbers starting with "628" so we can also test RouteNotFound -> FailedPrecondition.
        let route = MtRoute {
            order: 10,
            filters: vec![FilterDef::DestinationAddr("^628".to_owned())],
            kind: MtRouteKind::Static(cid.clone()),
            rate: Money::from_f64_rounded(0.05),
        };
        engine
            .config_store
            .upsert_mt_route(&MtRouteRecord {
                order: route.order,
                kind: "mt_route".into(),
                payload_json: serde_json::to_string(&route).unwrap(),
            })
            .await
            .unwrap();

        engine.reload_snapshot().await.unwrap();

        // Wait until the upstream mock SMPP connector is bound.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !engine.connectors.is_bound(&cid) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "connector failed to bind to mock SMSC"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let listener =
            bind_reuseport_listener(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind grpc");
        let addr = listener.local_addr().unwrap();
        let grpc_cancel = CancellationToken::new();
        let srv_engine = Arc::clone(&engine);
        let srv_cancel = grpc_cancel.clone();
        let server_task = tokio::spawn(async move {
            let res = match grpc_cfg {
                Some(cfg) => {
                    serve_grpc_listener_with_config(listener, srv_engine, cfg, srv_cancel).await
                }
                None => serve_grpc_listener(listener, srv_engine, srv_cancel).await,
            };
            if let Err(err) = res {
                panic!("gRPC server exited with error: {err}");
            }
        });

        Self {
            _dir: dir,
            engine,
            addr,
            grpc_cancel,
            smsc_cancel,
            server_task,
            captured_submits,
        }
    }

    async fn client(&self) -> SmsgGatewayClient<tonic::transport::Channel> {
        let uri = format!("http://{}", self.addr);
        SmsgGatewayClient::connect(uri)
            .await
            .expect("connect grpc client")
    }

    async fn shutdown(self) {
        self.grpc_cancel.cancel();
        self.engine.shutdown().await;
        self.smsc_cancel.cancel();
    }
}

fn with_basic_auth<T>(msg: T, user: &str, pass: &str) -> Request<T> {
    let mut req = Request::new(msg);
    let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
    let val = MetadataValue::try_from(format!("Basic {encoded}")).unwrap();
    req.metadata_mut().insert("authorization", val);
    req
}

fn with_header_auth<T>(msg: T, user: &str, pass: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("x-username", MetadataValue::try_from(user).unwrap());
    req.metadata_mut()
        .insert("x-password", MetadataValue::try_from(pass).unwrap());
    req
}

fn with_bearer_auth<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    let val = MetadataValue::try_from(format!("Bearer {token}")).unwrap();
    req.metadata_mut().insert("authorization", val);
    req
}

/// Client-side request stream that counts how many items are yielded.
struct CountingStream {
    items: std::vec::IntoIter<SubmitRequest>,
    yielded: Arc<AtomicUsize>,
}

impl Stream for CountingStream {
    type Item = SubmitRequest;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.items.next() {
            Some(item) => {
                self.yielded.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Some(item))
            }
            None => Poll::Ready(None),
        }
    }
}

#[tokio::test]
async fn grpc_ping_balance_rate_submit_batch_and_stream_2000() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;

    // 1. Ping (no auth required)
    let ping = client
        .ping(PingRequest {})
        .await
        .expect("ping")
        .into_inner();
    assert_eq!(ping.message, "smsg-rs/PONG");

    // 2. GetBalance (Basic auth)
    let bal = client
        .get_balance(with_basic_auth(BalanceRequest {}, "alice", "secret123"))
        .await
        .expect("get_balance")
        .into_inner();
    assert_eq!(bal.balance_micros, Some(1_000_000_000));
    assert_eq!(bal.sms_count, Some(10_000));

    // 3. CheckRate (x-username / x-password auth)
    let rate = client
        .check_rate(with_header_auth(
            RateRequest {
                to: "628123456789".to_owned(),
                from: Some("ACME".to_owned()),
                content: Some("Hello rate".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("check_rate")
        .into_inner();
    assert_eq!(rate.unit_rate_micros, 50_000);
    assert_eq!(rate.submit_sm_count, 1);

    // 4. Submit: valid
    let sub = client
        .submit(with_basic_auth(
            SubmitRequest {
                client_ref: "ref-1".to_owned(),
                to: "628111222333".to_owned(),
                from: Some("ACME".to_owned()),
                content: Some("Hello gRPC!".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("valid submit")
        .into_inner();
    assert!(!sub.message_id.is_empty());
    assert_eq!(sub.parts, 1);
    assert_eq!(sub.unit_rate_micros, 50_000);
    assert!(!sub.idempotency_replayed);

    // 5. Submit: missing auth -> Unauthenticated
    let unauth = client
        .submit(SubmitRequest {
            to: "628111222333".to_owned(),
            content: Some("no auth".to_owned()),
            ..Default::default()
        })
        .await
        .expect_err("expected unauthenticated");
    assert_eq!(unauth.code(), Code::Unauthenticated);

    // 6. Submit: invalid route -> FailedPrecondition
    let no_route = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "999999999".to_owned(),
                content: Some("no matching route".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("expected failed_precondition");
    assert_eq!(no_route.code(), Code::FailedPrecondition);

    // 7. SubmitBatch: mixed valid and invalid
    let batch = client
        .submit_batch(with_header_auth(
            SubmitBatchRequest {
                messages: vec![
                    SubmitRequest {
                        client_ref: "b-ok-1".to_owned(),
                        to: "628100000001".to_owned(),
                        content: Some("batch 1".to_owned()),
                        ..Default::default()
                    },
                    SubmitRequest {
                        client_ref: "b-bad-1".to_owned(),
                        to: "111000000000".to_owned(),
                        content: Some("batch bad route".to_owned()),
                        ..Default::default()
                    },
                    SubmitRequest {
                        client_ref: "b-ok-2".to_owned(),
                        to: "628100000002".to_owned(),
                        content: Some("batch 2".to_owned()),
                        ..Default::default()
                    },
                ],
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("submit_batch")
        .into_inner();
    assert_eq!(batch.accepted, 2);
    assert_eq!(batch.failed, 1);
    assert_eq!(batch.results.len(), 3);
    for ack in &batch.results {
        if ack.client_ref.starts_with("b-ok") {
            assert!(ack.ok, "expected ok for {}", ack.client_ref);
            assert!(!ack.message_id.is_empty());
            assert_eq!(ack.parts, 1);
            assert_eq!(ack.unit_rate_micros, 50_000);
            assert!(!ack.idempotency_replayed);
        } else {
            assert!(!ack.ok, "expected failure for {}", ack.client_ref);
            assert!(!ack.error.is_empty());
            assert_ne!(ack.smpp_status, 0);
            assert_eq!(ack.unit_rate_micros, 0);
            assert!(!ack.idempotency_replayed);
        }
    }

    // 8. StreamSubmit: 2,000 messages over one bidirectional HTTP/2 stream
    const STREAM_COUNT: usize = 2_000;
    let (tx, rx) = mpsc::channel::<SubmitRequest>(256);
    let sender = tokio::spawn(async move {
        for i in 0..STREAM_COUNT {
            let req = SubmitRequest {
                client_ref: format!("stream-{i}"),
                to: "628999888777".to_owned(),
                from: Some("ACME".to_owned()),
                content: Some(format!("msg #{i}")),
                ..Default::default()
            };
            if tx.send(req).await.is_err() {
                break;
            }
        }
    });

    let stream_req = with_header_auth(ReceiverStream::new(rx), "alice", "secret123");
    let mut ack_stream = client
        .stream_submit(stream_req)
        .await
        .expect("stream_submit")
        .into_inner();

    let mut seen_refs = HashSet::with_capacity(STREAM_COUNT);
    while let Some(ack) = ack_stream.message().await.expect("read ack") {
        assert!(
            ack.ok,
            "stream ack failed for {}: {}",
            ack.client_ref, ack.error
        );
        assert!(!ack.message_id.is_empty());
        assert_eq!(ack.parts, 1);
        assert_eq!(ack.unit_rate_micros, 50_000);
        assert!(!ack.idempotency_replayed);
        assert!(
            seen_refs.insert(ack.client_ref.clone()),
            "duplicate client_ref: {}",
            ack.client_ref
        );
    }

    sender.await.expect("sender task");
    assert_eq!(seen_refs.len(), STREAM_COUNT);
    for i in 0..STREAM_COUNT {
        assert!(seen_refs.contains(&format!("stream-{i}")));
    }

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_submit_propagates_client_ref_into_cdr_and_submit_log() {
    let cfg = EngineConfig {
        log_privacy: true,
        cdr: CdrConfig {
            enabled: true,
            store_enabled: true,
            log_body: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let harness = TestHarness::start_with_config(cfg).await;
    let endpoint = format!("http://{}", harness.addr);
    let mut client = SmsgGatewayClient::connect(endpoint)
        .await
        .expect("connect gRPC client");

    let resp = client
        .submit(with_basic_auth(
            SubmitRequest {
                client_ref: "grpc-campaign-99".to_owned(),
                to: "628111222333".to_owned(),
                from: Some("ACME".to_owned()),
                content: Some("gRPC secret OTP".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("gRPC submit")
        .into_inner();
    assert!(!resp.message_id.is_empty());

    let store = harness.engine.cdr.store().expect("cdr store").clone();
    let mut matched = None;
    for _ in 0..100 {
        harness.engine.cdr.flush().await;
        let page = store
            .query_submit_logs(&SubmitLogQuery {
                client_ref: Some("grpc-campaign-99".to_owned()),
                status: Some("ESME_ROK".to_owned()),
                ..Default::default()
            })
            .await
            .expect("query");
        if let Some(item) = page.items.into_iter().next() {
            matched = Some(item);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let entry = matched.expect("gRPC submission should be logged and acked in submit_log");
    assert_eq!(entry.client_ref.as_deref(), Some("grpc-campaign-99"));
    assert_eq!(entry.source_connector, "grpc");
    assert_eq!(entry.status, "ESME_ROK");
    assert_eq!(entry.status_code.as_deref(), Some("0x00000000"));
    assert_eq!(entry.trials, 1);
    assert_eq!(
        entry.short_message.as_deref(),
        Some("** 15 byte content **")
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_enforces_http_bulk_upfront_on_submit_batch_and_stream_submit() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;

    // `nobulk` can still call single Submit (`http_send = true`).
    let single = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("single ok".to_owned()),
                ..Default::default()
            },
            "nobulk",
            "secret123",
        ))
        .await
        .expect("nobulk single submit should succeed")
        .into_inner();
    assert!(!single.message_id.is_empty());

    // `nobulk` is rejected upfront on SubmitBatch with PERMISSION_DENIED.
    let batch_err = client
        .submit_batch(with_basic_auth(
            SubmitBatchRequest {
                messages: vec![SubmitRequest {
                    client_ref: "nb-1".to_owned(),
                    to: "628111222333".to_owned(),
                    content: Some("denied batch".to_owned()),
                    ..Default::default()
                }],
            },
            "nobulk",
            "secret123",
        ))
        .await
        .expect_err("http_bulk=false must reject SubmitBatch");
    assert_eq!(batch_err.code(), Code::PermissionDenied);

    // `nobulk` is rejected upfront on StreamSubmit with PERMISSION_DENIED.
    let yielded = Arc::new(AtomicUsize::new(0));
    let stream_req = with_basic_auth(
        CountingStream {
            items: vec![SubmitRequest {
                client_ref: "nb-s1".to_owned(),
                to: "628111222333".to_owned(),
                content: Some("denied stream".to_owned()),
                ..Default::default()
            }]
            .into_iter(),
            yielded: Arc::clone(&yielded),
        },
        "nobulk",
        "secret123",
    );
    let stream_err = client
        .stream_submit(stream_req)
        .await
        .expect_err("http_bulk=false must reject StreamSubmit upfront");
    assert_eq!(stream_err.code(), Code::PermissionDenied);

    // Only the 1 single Submit should ever have reached the upstream SMSC.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(harness.captured_submits.lock().await.len(), 1);

    // `alice` (`http_bulk = true`) succeeds on both SubmitBatch and StreamSubmit.
    let batch_ok = client
        .submit_batch(with_basic_auth(
            SubmitBatchRequest {
                messages: vec![SubmitRequest {
                    client_ref: "ok-1".to_owned(),
                    to: "628111222333".to_owned(),
                    content: Some("allowed batch".to_owned()),
                    ..Default::default()
                }],
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("http_bulk=true SubmitBatch should succeed")
        .into_inner();
    assert_eq!(batch_ok.accepted, 1);
    assert_eq!(batch_ok.failed, 0);

    let (tx, rx) = mpsc::channel(4);
    tx.send(SubmitRequest {
        client_ref: "ok-stream-1".to_owned(),
        to: "628111222333".to_owned(),
        content: Some("allowed stream".to_owned()),
        ..Default::default()
    })
    .await
    .unwrap();
    drop(tx);
    let mut acks = client
        .stream_submit(with_basic_auth(
            ReceiverStream::new(rx),
            "alice",
            "secret123",
        ))
        .await
        .expect("http_bulk=true StreamSubmit should succeed")
        .into_inner();
    let ack = acks
        .message()
        .await
        .expect("ack read")
        .expect("expected 1 ack");
    assert!(ack.ok);
    assert_eq!(ack.client_ref, "ok-stream-1");

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_unauthenticated_stream_submit_and_batch_fail_immediately_before_reading_items() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;

    // 1. StreamSubmit with wrong password fails upfront with UNAUTHENTICATED before processing any items.
    let (_tx, rx) = mpsc::channel::<SubmitRequest>(16);
    // Deliberately keep `_tx` open without sending anything: if the handler waited for an item
    // before authenticating, this RPC would hang instead of returning UNAUTHENTICATED immediately.
    let wrong_pw = tokio::time::timeout(
        Duration::from_secs(3),
        client.stream_submit(with_header_auth(
            ReceiverStream::new(rx),
            "alice",
            "wrong-password",
        )),
    )
    .await
    .expect("stream_submit must reject upfront without waiting for inbound items")
    .expect_err("wrong password must fail");
    assert_eq!(wrong_pw.code(), Code::Unauthenticated);

    // 2. StreamSubmit with missing credentials fails immediately with UNAUTHENTICATED.
    let (_tx2, rx2) = mpsc::channel::<SubmitRequest>(16);
    let no_auth = tokio::time::timeout(
        Duration::from_secs(3),
        client.stream_submit(Request::new(ReceiverStream::new(rx2))),
    )
    .await
    .expect("missing credentials must fail immediately")
    .expect_err("missing auth must fail");
    assert_eq!(no_auth.code(), Code::Unauthenticated);

    // 3. SubmitBatch with wrong password fails upfront with UNAUTHENTICATED.
    let batch_err = client
        .submit_batch(with_basic_auth(
            SubmitBatchRequest {
                messages: vec![SubmitRequest {
                    to: "628111222333".to_owned(),
                    content: Some("should not send".to_owned()),
                    ..Default::default()
                }],
            },
            "alice",
            "wrong-password",
        ))
        .await
        .expect_err("wrong password batch must fail");
    assert_eq!(batch_err.code(), Code::Unauthenticated);

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(harness.captured_submits.lock().await.is_empty());

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_submit_batch_exceeding_max_batch_size_returns_invalid_argument() {
    let grpc_cfg = GrpcServerConfig {
        max_batch_size: 3,
        ..Default::default()
    };
    let harness = TestHarness::start_with_grpc_config(grpc_cfg).await;
    let mut client = harness.client().await;

    let make_msg = |i: usize| SubmitRequest {
        client_ref: format!("m-{i}"),
        to: "628111222333".to_owned(),
        content: Some(format!("msg {i}")),
        ..Default::default()
    };

    // Exactly at cap (3) succeeds.
    let ok_resp = client
        .submit_batch(with_basic_auth(
            SubmitBatchRequest {
                messages: (0..3).map(make_msg).collect(),
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("batch of 3 should succeed")
        .into_inner();
    assert_eq!(ok_resp.accepted, 3);
    assert_eq!(ok_resp.failed, 0);

    // Exceeding cap (4 > 3) returns INVALID_ARGUMENT and submits nothing.
    let over_err = client
        .submit_batch(with_basic_auth(
            SubmitBatchRequest {
                messages: (0..4).map(make_msg).collect(),
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("batch of 4 must exceed max_batch_size=3");
    assert_eq!(over_err.code(), Code::InvalidArgument);
    assert!(
        over_err.message().contains("exceeds maximum"),
        "unexpected error message: {}",
        over_err.message()
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_raw_content_enforces_set_hex_content_authorization() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;

    // `nohex` (`set_hex_content = false`) is denied when sending `raw_content`.
    let denied = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                raw_content: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
                coding: Some(4),
                ..Default::default()
            },
            "nohex",
            "secret123",
        ))
        .await
        .expect_err("set_hex_content=false must deny raw_content");
    assert_eq!(denied.code(), Code::PermissionDenied);

    // `nohex` can still send regular text content.
    let text_ok = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("normal text".to_owned()),
                ..Default::default()
            },
            "nohex",
            "secret123",
        ))
        .await
        .expect("normal text should succeed")
        .into_inner();
    assert!(!text_ok.message_id.is_empty());

    // `alice` (`set_hex_content = true`) succeeds with raw_content and delivers exact bytes.
    let raw_payload = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let raw_ok = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                raw_content: Some(raw_payload.clone()),
                coding: Some(4),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("set_hex_content=true should allow raw_content")
        .into_inner();
    assert!(!raw_ok.message_id.is_empty());

    // Wait for both accepted SubmitSm PDUs to reach mock SMSC.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if harness.captured_submits.lock().await.len() >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for SubmitSm captures"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let captured = harness.captured_submits.lock().await;
    assert_eq!(captured.len(), 2);
    assert!(
        captured
            .iter()
            .any(|pdu| pdu.data_coding == 4 && pdu.short_message == raw_payload),
        "expected raw binary payload on SMPP wire, got: {captured:?}"
    );
    drop(captured);

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_validity_period_mins_propagates_as_16_char_smpp_relative_time() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;

    // 60 minutes -> 000000010000000R (1 hour relative SMPP time)
    client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("valid 60m".to_owned()),
                validity_period_mins: Some(60),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("60m submit should succeed");

    // 2880 minutes -> 000002000000000R (2 days relative SMPP time)
    client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("valid 2880m".to_owned()),
                validity_period_mins: Some(2880),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("2880m submit should succeed");

    // 0 minutes -> rejected with INVALID_ARGUMENT
    let zero_err = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("valid 0m".to_owned()),
                validity_period_mins: Some(0),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("validity_period_mins=0 must be rejected");
    assert_eq!(zero_err.code(), Code::InvalidArgument);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if harness.captured_submits.lock().await.len() >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for SubmitSm captures"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let captured = harness.captured_submits.lock().await;
    let vps: Vec<&str> = captured
        .iter()
        .map(|p| p.validity_period.as_str())
        .collect();
    for vp in &vps {
        assert_eq!(vp.len(), 16, "expected 16-char SMPP time, got '{vp}'");
        assert!(vp.ends_with('R'), "expected relative SMPP time, got '{vp}'");
    }
    assert!(vps.contains(&"000000010000000R"), "got: {vps:?}");
    assert!(vps.contains(&"000002000000000R"), "got: {vps:?}");
    drop(captured);

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_native_rustls_tls_handshake_and_rpc_succeeds() {
    let cert_dir = TempDir::new().expect("cert tempdir");
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate self-signed cert");
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    let cert_path = cert_dir.path().join("server.crt");
    let key_path = cert_dir.path().join("server.key");
    std::fs::write(&cert_path, &cert_pem).expect("write cert");
    std::fs::write(&key_path, &key_pem).expect("write key");

    let grpc_cfg = GrpcServerConfig {
        tls: Some(GrpcTlsConfig {
            cert_pem_path: cert_path,
            key_pem_path: key_path,
        }),
        ..Default::default()
    };
    let harness = TestHarness::start_with_grpc_config(grpc_cfg).await;

    // 1. Connect over native TLS with our self-signed CA cert and domain name "localhost".
    let tls_cfg = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(cert_pem))
        .domain_name("localhost");
    let channel = Endpoint::from_shared(format!("https://127.0.0.1:{}", harness.addr.port()))
        .expect("endpoint")
        .tls_config(tls_cfg)
        .expect("client tls config")
        .connect()
        .await
        .expect("TLS gRPC connect");

    let mut client = SmsgGatewayClient::new(channel);
    let ping = client
        .ping(PingRequest {})
        .await
        .expect("TLS ping")
        .into_inner();
    assert_eq!(ping.message, "smsg-rs/PONG");

    let sub = client
        .submit(with_basic_auth(
            SubmitRequest {
                client_ref: "tls-1".to_owned(),
                to: "628111222333".to_owned(),
                content: Some("Hello over TLS!".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("TLS submit")
        .into_inner();
    assert!(!sub.message_id.is_empty());

    // 2. Plaintext client attempting to speak HTTP/2 to the TLS port must fail.
    let plain_res = async {
        let mut plain_client = SmsgGatewayClient::connect(format!("http://{}", harness.addr))
            .await
            .map_err(|e| e.to_string())?;
        plain_client
            .ping(PingRequest {})
            .await
            .map_err(|e| e.to_string())
    }
    .await;
    assert!(
        plain_res.is_err(),
        "plaintext RPC to TLS gRPC server must fail"
    );

    harness.shutdown().await;
}

async fn ensure_grpc_ip_locked_out(
    client: &SmsgGatewayClient<tonic::transport::Channel>,
    engine: &GatewayEngine,
    expected_locked_ip: IpAddr,
    xff_header: &'static str,
) {
    // Sequential RPCs over TCP/HTTP2 under parallel coverage runs can take >250ms and let
    // AuthCache's 20/sec failure bucket replenish; send concurrent HTTP/2 bursts if needed.
    for _ in 0..5 {
        if engine.auth_cache.is_ip_blocked(expected_locked_ip) {
            return;
        }
        let burst = (0..30).map(|_| {
            let mut c = client.clone();
            async move {
                let mut req = with_header_auth(BalanceRequest {}, "ghost-probe", "badpw");
                req.metadata_mut()
                    .insert("x-forwarded-for", MetadataValue::from_static(xff_header));
                let err = c
                    .get_balance(req)
                    .await
                    .expect_err("unknown user must fail");
                assert_eq!(err.code(), Code::Unauthenticated);
            }
        });
        futures_util::future::join_all(burst).await;
    }
    assert!(
        engine.auth_cache.is_ip_blocked(expected_locked_ip),
        "expected {expected_locked_ip} to be locked out after auth failure bursts"
    );
}

#[tokio::test]
async fn grpc_trusted_proxy_xff_isolation_vs_untrusted_spoofing_ignored() {
    // Part A: Untrusted proxy (default trusted_proxies = []).
    // Spoofing x-forwarded-for must NOT bypass per-IP auth lockout on 127.0.0.1.
    let untrusted_harness = TestHarness::start().await;
    let mut untrusted_client = untrusted_harness.client().await;

    for _ in 0..25 {
        let mut req = with_header_auth(BalanceRequest {}, "ghost-probe", "badpw");
        req.metadata_mut().insert(
            "x-forwarded-for",
            MetadataValue::from_static("198.51.100.10"),
        );
        let err = untrusted_client
            .get_balance(req)
            .await
            .expect_err("unknown user must fail");
        assert_eq!(err.code(), Code::Unauthenticated);
    }
    ensure_grpc_ip_locked_out(
        &untrusted_client,
        &untrusted_harness.engine,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "198.51.100.10",
    )
    .await;

    // Even with a DIFFERENT spoofed x-forwarded-for and valid credentials, 127.0.0.1 is locked out.
    let mut spoofed_valid = with_header_auth(BalanceRequest {}, "alice", "secret123");
    spoofed_valid.metadata_mut().insert(
        "x-forwarded-for",
        MetadataValue::from_static("203.0.113.99"),
    );
    let locked_err = untrusted_client
        .get_balance(spoofed_valid)
        .await
        .expect_err("untrusted x-forwarded-for must be ignored so 127.0.0.1 stays locked out");
    assert_eq!(locked_err.code(), Code::Unauthenticated);
    untrusted_harness.shutdown().await;

    // Part B: Trusted proxy (`127.0.0.1/32`).
    // Failing auth as client 198.51.100.10 locks out ONLY 198.51.100.10, NOT 203.0.113.20!
    let trusted_cfg = GrpcServerConfig {
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        ..Default::default()
    };
    let trusted_harness = TestHarness::start_with_grpc_config(trusted_cfg).await;
    let mut trusted_client = trusted_harness.client().await;

    for _ in 0..25 {
        let mut req = with_header_auth(BalanceRequest {}, "ghost-probe", "badpw");
        req.metadata_mut().insert(
            "x-forwarded-for",
            MetadataValue::from_static("198.51.100.10"),
        );
        let err = trusted_client
            .get_balance(req)
            .await
            .expect_err("unknown user must fail");
        assert_eq!(err.code(), Code::Unauthenticated);
    }
    ensure_grpc_ip_locked_out(
        &trusted_client,
        &trusted_harness.engine,
        "198.51.100.10".parse().unwrap(),
        "198.51.100.10",
    )
    .await;

    // 198.51.100.10 itself is locked out even with valid credentials.
    let mut locked_client_req = with_header_auth(BalanceRequest {}, "alice", "secret123");
    locked_client_req.metadata_mut().insert(
        "x-forwarded-for",
        MetadataValue::from_static("198.51.100.10"),
    );
    let err_a = trusted_client
        .get_balance(locked_client_req)
        .await
        .expect_err("locked client IP 198.51.100.10 must be rejected");
    assert_eq!(err_a.code(), Code::Unauthenticated);

    // Spoofing a clean leftmost IP in XFF (`203.0.113.20, 198.51.100.10`) still resolves to
    // the rightmost untrusted IP `198.51.100.10` and stays locked out!
    let mut spoof_left = with_header_auth(BalanceRequest {}, "alice", "secret123");
    spoof_left.metadata_mut().insert(
        "x-forwarded-for",
        MetadataValue::from_static("203.0.113.20, 198.51.100.10"),
    );
    let err_spoof = trusted_client
        .get_balance(spoof_left)
        .await
        .expect_err("rightmost untrusted IP 198.51.100.10 must still be locked out");
    assert_eq!(err_spoof.code(), Code::Unauthenticated);

    // Legitimate other client `203.0.113.20` behind the same trusted proxy succeeds!
    let mut clean_client_req = with_header_auth(BalanceRequest {}, "alice", "secret123");
    clean_client_req.metadata_mut().insert(
        "x-forwarded-for",
        MetadataValue::from_static("203.0.113.20"),
    );
    let ok_bal = trusted_client
        .get_balance(clean_client_req)
        .await
        .expect("distinct client IP behind trusted proxy must succeed")
        .into_inner();
    assert_eq!(ok_bal.balance_micros, Some(1_000_000_000));

    trusted_harness.shutdown().await;
}

#[tokio::test]
async fn grpc_max_decoding_message_size_rejects_oversized_request() {
    let grpc_cfg = GrpcServerConfig {
        max_decoding_message_size: 256,
        ..Default::default()
    };
    let harness = TestHarness::start_with_grpc_config(grpc_cfg).await;
    let mut client = harness.client().await;

    // Small payload fits under 256 bytes.
    client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("short".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("small submit should succeed");

    // Oversized payload (> 256 bytes) is rejected by tonic decoding limit.
    let err = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("A".repeat(1024)),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("oversized request must be rejected");
    assert_eq!(err.code(), Code::OutOfRange);

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_tls_missing_cert_file_returns_error() {
    let dir = TempDir::new().expect("tempdir");
    let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
        .await
        .expect("open engine");
    let listener =
        bind_reuseport_listener(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind grpc");
    let cfg = GrpcServerConfig {
        tls: Some(GrpcTlsConfig {
            cert_pem_path: dir.path().join("does-not-exist.crt"),
            key_pem_path: dir.path().join("does-not-exist.key"),
        }),
        ..Default::default()
    };
    let cancel = CancellationToken::new();
    let err = serve_grpc_listener_with_config(listener, Arc::clone(&engine), cfg, cancel)
        .await
        .expect_err("missing cert file must return error");
    assert!(
        err.to_string().contains("does-not-exist.crt"),
        "unexpected error: {err}"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn grpc_tls_hot_reload_swaps_cert_without_restart() {
    let cert_dir = TempDir::new().expect("cert tempdir");
    let cert_path = cert_dir.path().join("grpc.crt");
    let key_path = cert_dir.path().join("grpc.key");

    let cert1 = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert1_pem = cert1.cert.pem();
    let cert2_pem = cert2.cert.pem();

    std::fs::write(&cert_path, &cert1_pem).unwrap();
    std::fs::write(&key_path, cert1.key_pair.serialize_pem()).unwrap();

    let reloadable = ReloadableGrpcTls::from_files(&cert_path, &key_path).unwrap();
    let grpc_cfg = GrpcServerConfig {
        reloadable_tls: Some(reloadable.clone()),
        ..Default::default()
    };
    let harness = TestHarness::start_with_grpc_config(grpc_cfg).await;
    let endpoint_url = format!("https://127.0.0.1:{}", harness.addr.port());

    // 1. Existing client trusting cert1 connects and pings successfully.
    let channel1 = Endpoint::from_shared(endpoint_url.clone())
        .unwrap()
        .tls_config(
            ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(&cert1_pem))
                .domain_name("localhost"),
        )
        .unwrap()
        .connect()
        .await
        .expect("cert1 gRPC connect");
    let mut client1 = SmsgGatewayClient::new(channel1);
    assert_eq!(
        client1
            .ping(PingRequest {})
            .await
            .unwrap()
            .into_inner()
            .message,
        "smsg-rs/PONG"
    );

    // 2. Swap cert1 -> cert2 on disk and hot-reload without restarting the listener.
    std::fs::write(&cert_path, &cert2_pem).unwrap();
    std::fs::write(&key_path, cert2.key_pair.serialize_pem()).unwrap();
    reloadable
        .reload_from_files(&cert_path, &key_path)
        .expect("hot-reload gRPC TLS cert2");

    // Existing HTTP/2 connection remains functional.
    assert_eq!(
        client1
            .ping(PingRequest {})
            .await
            .unwrap()
            .into_inner()
            .message,
        "smsg-rs/PONG"
    );

    // New TLS connection trusting cert2 succeeds.
    let channel2 = Endpoint::from_shared(endpoint_url.clone())
        .unwrap()
        .tls_config(
            ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(&cert2_pem))
                .domain_name("localhost"),
        )
        .unwrap()
        .connect()
        .await
        .expect("cert2 gRPC connect after reload");
    let mut client2 = SmsgGatewayClient::new(channel2);
    assert_eq!(
        client2
            .ping(PingRequest {})
            .await
            .unwrap()
            .into_inner()
            .message,
        "smsg-rs/PONG"
    );

    // New TLS connection trusting only old cert1 must fail verification.
    let stale_connect = Endpoint::from_shared(endpoint_url.clone())
        .unwrap()
        .tls_config(
            ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(&cert1_pem))
                .domain_name("localhost"),
        )
        .unwrap()
        .connect()
        .await;
    assert!(
        stale_connect.is_err(),
        "new gRPC TLS connection trusting only old cert1 must fail after reload"
    );

    // Corrupt cert on disk returns Err and keeps cert2 active.
    std::fs::write(&cert_path, b"not a pem").unwrap();
    assert!(reloadable.reload_from_files(&cert_path, &key_path).is_err());

    let channel2b = Endpoint::from_shared(endpoint_url)
        .unwrap()
        .tls_config(
            ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(&cert2_pem))
                .domain_name("localhost"),
        )
        .unwrap()
        .connect()
        .await
        .expect("cert2 must remain active after failed gRPC reload");
    let mut client2b = SmsgGatewayClient::new(channel2b);
    assert_eq!(
        client2b
            .ping(PingRequest {})
            .await
            .unwrap()
            .into_inner()
            .message,
        "smsg-rs/PONG"
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_proto_enums_dlr_method_and_custom_tlv_value_type() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;

    // Valid DlrMethod enum + CustomTlvProto enum values succeed.
    let ok = client
        .submit(with_basic_auth(
            SubmitRequest {
                client_ref: "enum-ok".to_owned(),
                to: "628111222333".to_owned(),
                content: Some("enum test".to_owned()),
                dlr_method: DlrMethod::Post as i32,
                custom_tlvs: vec![
                    CustomTlvProto {
                        tag: 0x1400,
                        value_type: TlvValueType::OctetString as i32,
                        value: vec![0xAA, 0xBB],
                    },
                    CustomTlvProto {
                        tag: 0x1401,
                        value_type: TlvValueType::Uint16 as i32,
                        value: vec![0x00, 0x2A],
                    },
                ],
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("valid enum submit should succeed")
        .into_inner();
    assert!(!ok.message_id.is_empty());
    assert_eq!(ok.unit_rate_micros, 50_000);

    // Unspecified TlvValueType must be rejected with INVALID_ARGUMENT.
    let bad_tlv = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("bad tlv".to_owned()),
                custom_tlvs: vec![CustomTlvProto {
                    tag: 0x1400,
                    value_type: TlvValueType::Unspecified as i32,
                    value: vec![1],
                }],
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("TLV_VALUE_TYPE_UNSPECIFIED must fail");
    assert_eq!(bad_tlv.code(), Code::InvalidArgument);

    // Unknown raw DlrMethod enum integer must be rejected with INVALID_ARGUMENT.
    let bad_dlr = client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("bad dlr method".to_owned()),
                dlr_method: 42,
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("unknown DlrMethod enum must fail");
    assert_eq!(bad_dlr.code(), Code::InvalidArgument);

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_idempotency_key_deduplicates_without_double_charge() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;

    let before = client
        .get_balance(with_basic_auth(BalanceRequest {}, "alice", "secret123"))
        .await
        .unwrap()
        .into_inner()
        .balance_micros
        .unwrap();
    assert_eq!(before, 1_000_000_000);

    let first = client
        .submit(with_basic_auth(
            SubmitRequest {
                client_ref: "idem-1".to_owned(),
                to: "628111222333".to_owned(),
                content: Some("idempotent message".to_owned()),
                idempotency_key: Some("grpc-idem-key-001".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("first submit")
        .into_inner();
    assert!(!first.idempotency_replayed);
    assert_eq!(first.unit_rate_micros, 50_000);

    // Second unary Submit with identical idempotency_key replays without double-charging.
    let second = client
        .submit(with_basic_auth(
            SubmitRequest {
                client_ref: "idem-1-retry".to_owned(),
                to: "628111222333".to_owned(),
                content: Some("idempotent message".to_owned()),
                idempotency_key: Some("grpc-idem-key-001".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("replayed submit")
        .into_inner();
    assert!(second.idempotency_replayed);
    assert_eq!(second.message_id, first.message_id);
    assert_eq!(second.unit_rate_micros, first.unit_rate_micros);
    assert_eq!(second.parts, first.parts);

    // Reusing the same idempotency_key with a DIFFERENT payload returns AlreadyExists (Conflict).
    let mismatch_err = client
        .submit(with_basic_auth(
            SubmitRequest {
                client_ref: "idem-mismatch".to_owned(),
                to: "628999888777".to_owned(),
                content: Some("different destination and text".to_owned()),
                idempotency_key: Some("grpc-idem-key-001".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("mismatched payload with same idempotency_key must fail");
    assert_eq!(mismatch_err.code(), tonic::Code::AlreadyExists);

    // SubmitBatch with the same key also reports idempotency_replayed = true.
    let batch = client
        .submit_batch(with_basic_auth(
            SubmitBatchRequest {
                messages: vec![SubmitRequest {
                    client_ref: "idem-batch".to_owned(),
                    to: "628111222333".to_owned(),
                    content: Some("idempotent message".to_owned()),
                    idempotency_key: Some("grpc-idem-key-001".to_owned()),
                    ..Default::default()
                }],
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("replayed batch")
        .into_inner();
    assert_eq!(batch.accepted, 1);
    assert_eq!(batch.failed, 0);
    assert!(batch.results[0].idempotency_replayed);
    assert_eq!(batch.results[0].message_id, first.message_id);
    assert_eq!(batch.results[0].unit_rate_micros, 50_000);

    // Verify only ONE charge (50_000 micros) and ONE upstream SubmitSm occurred.
    let after = client
        .get_balance(with_basic_auth(BalanceRequest {}, "alice", "secret123"))
        .await
        .unwrap()
        .into_inner()
        .balance_micros
        .unwrap();
    assert_eq!(after, before - 50_000);

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(harness.captured_submits.lock().await.len(), 1);

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_get_message_status_owner_cross_user_and_unknown() {
    let cfg = EngineConfig {
        cdr: CdrConfig {
            enabled: true,
            store_enabled: true,
            log_body: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let harness = TestHarness::start_with_config(cfg).await;
    let mut client = harness.client().await;

    let sub = client
        .submit(with_basic_auth(
            SubmitRequest {
                client_ref: "status-ref-7".to_owned(),
                to: "628111222333".to_owned(),
                from: Some("ACME".to_owned()),
                content: Some("track me".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .expect("submit")
        .into_inner();

    // Poll briefly until CDR flushes the accepted/acked submit_log record.
    let mut status_resp = None;
    for _ in 0..100 {
        harness.engine.cdr.flush().await;
        match client
            .get_message_status(with_basic_auth(
                MessageStatusRequest {
                    message_id: sub.message_id.clone(),
                },
                "alice",
                "secret123",
            ))
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.status == "ESME_ROK" {
                    status_resp = Some(inner);
                    break;
                }
            }
            Err(err) if err.code() == Code::NotFound => {}
            Err(err) => panic!("unexpected get_message_status error: {err}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let status = status_resp.expect("owner must observe message status");
    assert_eq!(status.message_id, sub.message_id);
    assert_eq!(status.client_ref.as_deref(), Some("status-ref-7"));
    assert_eq!(status.source_addr, "ACME");
    assert_eq!(status.dest_addr, "628111222333");
    assert_eq!(status.parts, 1);
    assert_eq!(status.status, "ESME_ROK");
    assert_eq!(status.smpp_status.as_deref(), Some("0x00000000"));
    assert_eq!(status.connector_id.as_deref(), Some("smpp01"));
    assert!(status.smsc_msg_id.is_some());
    assert_eq!(status.unit_rate_micros, 50_000);
    assert_eq!(status.total_charge_micros, 50_000);
    assert!(status.created_at_unix > 0);

    // Cross-user isolation: `nobulk` (usr2) cannot read `alice`'s (usr1) message -> NOT_FOUND.
    let cross_err = client
        .get_message_status(with_basic_auth(
            MessageStatusRequest {
                message_id: sub.message_id.clone(),
            },
            "nobulk",
            "secret123",
        ))
        .await
        .expect_err("cross-user status lookup must return NOT_FOUND");
    assert_eq!(cross_err.code(), Code::NotFound);

    // Unknown message ID -> NOT_FOUND.
    let unknown_err = client
        .get_message_status(with_basic_auth(
            MessageStatusRequest {
                message_id: "00000000-0000-0000-0000-000000000000".to_owned(),
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("unknown message_id must return NOT_FOUND");
    assert_eq!(unknown_err.code(), Code::NotFound);

    // Empty message ID -> INVALID_ARGUMENT.
    let empty_err = client
        .get_message_status(with_basic_auth(
            MessageStatusRequest {
                message_id: "   ".to_owned(),
            },
            "alice",
            "secret123",
        ))
        .await
        .expect_err("empty message_id must return INVALID_ARGUMENT");
    assert_eq!(empty_err.code(), Code::InvalidArgument);

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_bearer_api_key_auth_works_and_respects_scopes_and_revocation() {
    let cfg = EngineConfig {
        cdr: CdrConfig {
            enabled: true,
            store_enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let harness = TestHarness::start_with_config(cfg).await;
    let mut client = harness.client().await;

    let alice_uid = Uid::new("usr1").unwrap();
    let (record, full_key) = harness
        .engine
        .create_api_key(
            &alice_uid,
            "grpc-rw-key".to_owned(),
            vec![
                "messages:write".to_owned(),
                "messages:read".to_owned(),
                "balance:read".to_owned(),
                "rate:read".to_owned(),
            ],
            None,
        )
        .await
        .expect("create api key");

    // Restricted key with only messages:write cannot call GetBalance or CheckRate.
    let (_write_only_rec, write_only_key) = harness
        .engine
        .create_api_key(
            &alice_uid,
            "grpc-write-only".to_owned(),
            vec!["messages:write".to_owned()],
            None,
        )
        .await
        .expect("create write-only api key");
    let bal_denied = client
        .get_balance(with_bearer_auth(BalanceRequest {}, &write_only_key))
        .await
        .expect_err("write-only key must be denied GetBalance");
    assert_eq!(bal_denied.code(), tonic::Code::PermissionDenied);
    let rate_denied = client
        .check_rate(with_bearer_auth(
            RateRequest {
                to: "628123456789".to_owned(),
                content: Some("denied rate".to_owned()),
                ..Default::default()
            },
            &write_only_key,
        ))
        .await
        .expect_err("write-only key must be denied CheckRate");
    assert_eq!(rate_denied.code(), tonic::Code::PermissionDenied);

    // 1. GetBalance with Bearer API key
    let bal = client
        .get_balance(with_bearer_auth(BalanceRequest {}, &full_key))
        .await
        .expect("bearer get_balance")
        .into_inner();
    assert_eq!(bal.balance_micros, Some(1_000_000_000));

    // 2. CheckRate with Bearer API key
    let rate = client
        .check_rate(with_bearer_auth(
            RateRequest {
                to: "628123456789".to_owned(),
                content: Some("rate via bearer".to_owned()),
                ..Default::default()
            },
            &full_key,
        ))
        .await
        .expect("bearer check_rate")
        .into_inner();
    assert_eq!(rate.unit_rate_micros, 50_000);

    // 3. Submit with Bearer API key
    let sub = client
        .submit(with_bearer_auth(
            SubmitRequest {
                client_ref: "bearer-1".to_owned(),
                to: "628123456789".to_owned(),
                content: Some("hello bearer".to_owned()),
                ..Default::default()
            },
            &full_key,
        ))
        .await
        .expect("bearer submit")
        .into_inner();
    assert_eq!(sub.unit_rate_micros, 50_000);

    // 4. SubmitBatch with Bearer API key
    let batch = client
        .submit_batch(with_bearer_auth(
            SubmitBatchRequest {
                messages: vec![SubmitRequest {
                    client_ref: "bearer-batch-1".to_owned(),
                    to: "628123456789".to_owned(),
                    content: Some("hello batch bearer".to_owned()),
                    ..Default::default()
                }],
            },
            &full_key,
        ))
        .await
        .expect("bearer submit_batch")
        .into_inner();
    assert_eq!(batch.accepted, 1);

    // 5. StreamSubmit with Bearer API key
    let (tx, rx) = mpsc::channel(4);
    tx.send(SubmitRequest {
        client_ref: "bearer-stream-1".to_owned(),
        to: "628123456789".to_owned(),
        content: Some("hello stream bearer".to_owned()),
        ..Default::default()
    })
    .await
    .unwrap();
    drop(tx);
    let mut acks = client
        .stream_submit(with_bearer_auth(ReceiverStream::new(rx), &full_key))
        .await
        .expect("bearer stream_submit")
        .into_inner();
    let ack = acks.message().await.unwrap().expect("one ack");
    assert!(ack.ok);
    assert_eq!(ack.unit_rate_micros, 50_000);

    // 6. GetMessageStatus with Bearer API key
    let mut found = false;
    for _ in 0..100 {
        harness.engine.cdr.flush().await;
        if let Ok(resp) = client
            .get_message_status(with_bearer_auth(
                MessageStatusRequest {
                    message_id: sub.message_id.clone(),
                },
                &full_key,
            ))
            .await
        {
            assert_eq!(resp.into_inner().message_id, sub.message_id);
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(found, "bearer GetMessageStatus should succeed");

    // 7. Read-only key cannot Submit (PERMISSION_DENIED), but can GetMessageStatus.
    let (_ro_rec, ro_key) = harness
        .engine
        .create_api_key(
            &alice_uid,
            "grpc-ro-key".to_owned(),
            vec!["messages:read".to_owned()],
            None,
        )
        .await
        .expect("create ro key");
    let ro_submit_err = client
        .submit(with_bearer_auth(
            SubmitRequest {
                to: "628123456789".to_owned(),
                content: Some("blocked".to_owned()),
                ..Default::default()
            },
            &ro_key,
        ))
        .await
        .expect_err("read-only key must be denied Submit");
    assert_eq!(ro_submit_err.code(), Code::PermissionDenied);

    let ro_status = client
        .get_message_status(with_bearer_auth(
            MessageStatusRequest {
                message_id: sub.message_id.clone(),
            },
            &ro_key,
        ))
        .await
        .expect("read-only key can call GetMessageStatus")
        .into_inner();
    assert_eq!(ro_status.message_id, sub.message_id);

    // 8. Revoking the key rejects subsequent calls immediately with UNAUTHENTICATED.
    assert!(harness.engine.revoke_api_key(&record.key_id).await.unwrap());
    let revoked_err = client
        .get_balance(with_bearer_auth(BalanceRequest {}, &full_key))
        .await
        .expect_err("revoked API key must fail");
    assert_eq!(revoked_err.code(), Code::Unauthenticated);

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_health_v1_check_and_reflection_v1_list_services() {
    use tonic_health::pb::HealthCheckRequest;
    use tonic_health::pb::health_check_response::ServingStatus;
    use tonic_health::pb::health_client::HealthClient;
    use tonic_reflection::pb::v1::ServerReflectionRequest;
    use tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient;
    use tonic_reflection::pb::v1::server_reflection_request::MessageRequest;
    use tonic_reflection::pb::v1::server_reflection_response::MessageResponse;

    let harness = TestHarness::start().await;
    let channel = Endpoint::from_shared(format!("http://{}", harness.addr))
        .expect("endpoint")
        .connect()
        .await
        .expect("connect channel");

    // 1. grpc.health.v1.Health Check returns SERVING for overall ("") and SmsgGateway.
    let mut health = HealthClient::new(channel.clone());

    let overall = health
        .check(HealthCheckRequest {
            service: String::new(),
        })
        .await
        .expect("overall health check")
        .into_inner();
    assert_eq!(overall.status, ServingStatus::Serving as i32);

    let gateway = health
        .check(HealthCheckRequest {
            service: "smsg.v2.SmsgGateway".to_owned(),
        })
        .await
        .expect("gateway health check")
        .into_inner();
    assert_eq!(gateway.status, ServingStatus::Serving as i32);

    // 2. grpc.reflection.v1 lists `smsg.v2.SmsgGateway` and `grpc.health.v1.Health`.
    let mut reflection = ServerReflectionClient::new(channel);

    let (tx, rx) = mpsc::channel(2);
    tx.send(ServerReflectionRequest {
        host: String::new(),
        message_request: Some(MessageRequest::ListServices(String::new())),
    })
    .await
    .unwrap();
    drop(tx);

    let mut resp_stream = reflection
        .server_reflection_info(ReceiverStream::new(rx))
        .await
        .expect("server_reflection_info")
        .into_inner();

    let resp = resp_stream
        .message()
        .await
        .expect("read reflection response")
        .expect("expected one reflection response");

    let services: Vec<String> = match resp.message_response {
        Some(MessageResponse::ListServicesResponse(list)) => {
            list.service.into_iter().map(|s| s.name).collect()
        }
        other => panic!("expected ListServicesResponse, got: {other:?}"),
    };
    assert!(
        services.iter().any(|s| s == "smsg.v2.SmsgGateway"),
        "expected smsg.v2.SmsgGateway in reflection list, got: {services:?}"
    );
    assert!(
        services.iter().any(|s| s == "grpc.health.v1.Health"),
        "expected grpc.health.v1.Health in reflection list, got: {services:?}"
    );

    // 3. Health Watch observes SERVING and then transitions to NOT_SERVING on shutdown cancellation.
    let mut watch_stream = health
        .watch(HealthCheckRequest {
            service: "smsg.v2.SmsgGateway".to_owned(),
        })
        .await
        .expect("health watch")
        .into_inner();

    let first = watch_stream
        .message()
        .await
        .expect("initial watch message")
        .expect("expected SERVING");
    assert_eq!(first.status, ServingStatus::Serving as i32);

    harness.grpc_cancel.cancel();
    let second = tokio::time::timeout(Duration::from_secs(3), watch_stream.message())
        .await
        .expect("watch should emit NOT_SERVING on cancel")
        .expect("watch stream ok")
        .expect("expected NOT_SERVING status");
    assert_eq!(second.status, ServingStatus::NotServing as i32);

    drop(watch_stream);
    harness.engine.shutdown().await;
    harness.smsc_cancel.cancel();
}

#[tokio::test]
async fn grpc_telemetry_counts_requests_errors_latency_and_active_streams() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;
    let telemetry = Arc::clone(&harness.engine.telemetry);

    assert_eq!(telemetry.grpc_requests_total.load(Ordering::Relaxed), 0);
    assert_eq!(telemetry.grpc_errors_total.load(Ordering::Relaxed), 0);
    assert_eq!(telemetry.grpc_active_streams.load(Ordering::Relaxed), 0);
    assert_eq!(telemetry.grpc_submit_latency.snapshot().count, 0);

    // 1. Successful Ping (+1 request, +0 errors)
    client.ping(PingRequest {}).await.unwrap();
    assert_eq!(telemetry.grpc_requests_total.load(Ordering::Relaxed), 1);
    assert_eq!(telemetry.grpc_errors_total.load(Ordering::Relaxed), 0);

    // 2. Successful Submit (+1 request, +0 errors, +1 grpc_submit_latency observation)
    client
        .submit(with_basic_auth(
            SubmitRequest {
                to: "628111222333".to_owned(),
                content: Some("telemetry ok".to_owned()),
                ..Default::default()
            },
            "alice",
            "secret123",
        ))
        .await
        .unwrap();
    assert_eq!(telemetry.grpc_requests_total.load(Ordering::Relaxed), 2);
    assert_eq!(telemetry.grpc_errors_total.load(Ordering::Relaxed), 0);
    assert_eq!(telemetry.grpc_submit_latency.snapshot().count, 1);

    // 3. Failing Submit (unauthenticated -> +1 request, +1 error)
    let err = client
        .submit(SubmitRequest {
            to: "628111222333".to_owned(),
            content: Some("no auth".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert_eq!(telemetry.grpc_requests_total.load(Ordering::Relaxed), 3);
    assert_eq!(telemetry.grpc_errors_total.load(Ordering::Relaxed), 1);

    // 4. Active StreamSubmit increments `grpc_active_streams` while open and returns to 0 on drop.
    let (tx, rx) = mpsc::channel(4);
    let mut ack_stream = client
        .stream_submit(with_basic_auth(
            ReceiverStream::new(rx),
            "alice",
            "secret123",
        ))
        .await
        .expect("stream_submit")
        .into_inner();
    assert_eq!(telemetry.grpc_requests_total.load(Ordering::Relaxed), 4);
    assert_eq!(telemetry.grpc_active_streams.load(Ordering::Relaxed), 1);

    tx.send(SubmitRequest {
        client_ref: "t-1".to_owned(),
        to: "628111222333".to_owned(),
        content: Some("stream telemetry".to_owned()),
        ..Default::default()
    })
    .await
    .unwrap();
    let ack = ack_stream.message().await.unwrap().expect("ack");
    assert!(ack.ok);
    assert_eq!(telemetry.grpc_active_streams.load(Ordering::Relaxed), 1);
    assert_eq!(telemetry.grpc_submit_latency.snapshot().count, 2);

    // Close and drop stream; RAII guard must decrement `grpc_active_streams` back to 0.
    drop(tx);
    while ack_stream.message().await.unwrap().is_some() {}
    drop(ack_stream);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while telemetry.grpc_active_streams.load(Ordering::Relaxed) != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "grpc_active_streams did not return to 0 after stream drop"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(telemetry.grpc_active_streams.load(Ordering::Relaxed), 0);

    harness.shutdown().await;
}

async fn open_idle_stream(
    client: &mut SmsgGatewayClient<tonic::transport::Channel>,
) -> Result<
    (
        mpsc::Sender<SubmitRequest>,
        tonic::Streaming<smsg_grpc::proto::SubmitAck>,
    ),
    tonic::Status,
> {
    let (tx, rx) = mpsc::channel(4);
    let stream = client
        .stream_submit(with_basic_auth(
            ReceiverStream::new(rx),
            "alice",
            "secret123",
        ))
        .await?
        .into_inner();
    Ok((tx, stream))
}

#[tokio::test]
async fn grpc_stream_submit_over_max_concurrent_streams_is_resource_exhausted_and_permit_released()
{
    let harness = TestHarness::start_with_grpc_config(GrpcServerConfig {
        max_concurrent_streams: 2,
        ..GrpcServerConfig::default()
    })
    .await;
    let mut client = harness.client().await;

    let (tx1, mut s1) = open_idle_stream(&mut client).await.expect("stream 1");
    let (_tx2, _s2) = open_idle_stream(&mut client).await.expect("stream 2");

    let err = open_idle_stream(&mut client)
        .await
        .expect_err("third concurrent stream must be rejected");
    assert_eq!(err.code(), Code::ResourceExhausted);

    // Closing stream 1 releases its permit so a new stream can be opened.
    drop(tx1);
    while s1.message().await.unwrap().is_some() {}
    drop(s1);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match open_idle_stream(&mut client).await {
            Ok(_) => break,
            Err(status) => {
                assert_eq!(status.code(), Code::ResourceExhausted);
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "stream permit was not released after stream close"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_idle_stream_submit_terminates_promptly_on_engine_cancel() {
    let harness = TestHarness::start().await;
    let mut client = harness.client().await;

    let (_tx, mut stream) = open_idle_stream(&mut client).await.expect("stream");
    harness.engine.cancel.cancel();

    let res = tokio::time::timeout(Duration::from_secs(2), stream.message())
        .await
        .expect("idle StreamSubmit must terminate promptly after engine.cancel");
    match res {
        Ok(None) => {}
        Ok(Some(ack)) => panic!("unexpected ack after cancel: {ack:?}"),
        Err(status) => assert_eq!(status.code(), Code::Unavailable),
    }

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_idle_stream_submit_terminates_promptly_on_server_cancel() {
    let mut harness = TestHarness::start_with_grpc_config(GrpcServerConfig::default()).await;
    let mut client = harness.client().await;

    let (_tx, mut stream) = open_idle_stream(&mut client).await.expect("stream");
    // Cancel ONLY the gRPC server's `cancel` token without cancelling `engine.cancel`.
    harness.grpc_cancel.cancel();

    let res = tokio::time::timeout(Duration::from_secs(2), stream.message())
        .await
        .expect("idle StreamSubmit must terminate promptly after server cancel");
    match res {
        Ok(None) => {}
        Ok(Some(ack)) => panic!("unexpected ack after server cancel: {ack:?}"),
        Err(status) => assert_eq!(status.code(), Code::Unavailable),
    }

    // Even with the client and request sender still alive, `serve_grpc_listener_with_config`
    // must drain and return promptly once the stream closes.
    tokio::time::timeout(Duration::from_secs(2), &mut harness.server_task)
        .await
        .expect("serve_grpc_listener_with_config must return promptly after server cancel")
        .expect("gRPC server task must finish cleanly");
    assert!(
        !harness.engine.cancel.is_cancelled(),
        "test invariant: engine.cancel was not cancelled"
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn grpc_idle_stream_submit_terminates_after_stream_idle_timeout() {
    let harness = TestHarness::start_with_grpc_config(GrpcServerConfig {
        stream_idle_timeout: Duration::from_millis(200),
        ..GrpcServerConfig::default()
    })
    .await;
    let mut client = harness.client().await;

    let (_tx, mut stream) = open_idle_stream(&mut client).await.expect("stream");

    let res = tokio::time::timeout(Duration::from_secs(3), stream.message())
        .await
        .expect("idle StreamSubmit must terminate after stream_idle_timeout");
    match res {
        Ok(None) => {}
        Ok(Some(ack)) => panic!("unexpected ack on idle stream: {ack:?}"),
        Err(status) => assert_eq!(status.code(), Code::DeadlineExceeded),
    }

    harness.shutdown().await;
}
