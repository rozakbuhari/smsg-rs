use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use smsg_core::{Cid, Gid, Group, Money, PasswordHash, SmppClientConfig, Uid, User};
use smsg_engine::{CdrConfig, EngineConfig, GatewayEngine};
use smsg_grpc::proto::smsg_gateway_client::SmsgGatewayClient;
use smsg_grpc::proto::{
    BalanceRequest, PingRequest, RateRequest, SubmitBatchRequest, SubmitRequest,
};
use smsg_grpc::{bind_reuseport_listener, serve_grpc_listener};
use smsg_router::{FilterDef, MtRoute, MtRouteKind};
use smsg_store::{CdrStore, ConfigStore, MtRouteRecord, SubmitLogQuery};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::metadata::MetadataValue;
use tonic::{Code, Request};

/// Minimal mock SMPP v3.4 SMSC responder so the engine's upstream connector binds cleanly.
async fn spawn_mock_smsc() -> (u16, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind smsc");
    let port = listener.local_addr().unwrap().port();
    let cancel = CancellationToken::new();
    let accept_cancel = cancel.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break };
                    let _ = stream.set_nodelay(true);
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
                                    // SubmitSm -> SubmitSmResp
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

    (port, cancel)
}

struct TestHarness {
    _dir: TempDir,
    engine: Arc<GatewayEngine>,
    addr: SocketAddr,
    grpc_cancel: CancellationToken,
    smsc_cancel: CancellationToken,
}

impl TestHarness {
    async fn start() -> Self {
        Self::start_with_config(EngineConfig::default()).await
    }

    async fn start_with_config(cfg: EngineConfig) -> Self {
        let (smsc_port, smsc_cancel) = spawn_mock_smsc().await;
        let dir = TempDir::new().expect("tempdir");
        let engine = GatewayEngine::open(dir.path(), cfg)
            .await
            .expect("open engine");

        let gid = Gid::new("grp1").unwrap();
        let uid = Uid::new("usr1").unwrap();
        let cid = Cid::new("smpp01").unwrap();

        engine
            .config_store
            .upsert_group(&Group::new(gid.clone()))
            .await
            .unwrap();

        let mut user = User::new(
            uid.clone(),
            gid,
            "alice",
            PasswordHash::from_legacy_md5_plain("secret123"),
        );
        user.mt.quotas.balance = Some(Money::from_f64_rounded(1000.0));
        user.mt.quotas.submit_sm_count = Some(10_000);
        engine.config_store.upsert_user(&user).await.unwrap();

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
        tokio::spawn(async move {
            let _ = serve_grpc_listener(listener, srv_engine, srv_cancel).await;
        });

        Self {
            _dir: dir,
            engine,
            addr,
            grpc_cancel,
            smsc_cancel,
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
    assert_eq!(ping.message, "Jasmin/PONG");

    // 2. GetBalance (Basic auth)
    let bal = client
        .get_balance(with_basic_auth(BalanceRequest {}, "alice", "secret123"))
        .await
        .expect("get_balance")
        .into_inner();
    assert!((bal.balance.unwrap() - 1000.0).abs() < 1e-6);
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
    assert!((rate.unit_rate - 0.05).abs() < 1e-6);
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
    assert!((sub.unit_rate - 0.05).abs() < 1e-6);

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
        } else {
            assert!(!ack.ok, "expected failure for {}", ack.client_ref);
            assert!(!ack.error.is_empty());
            assert_ne!(ack.smpp_status, 0);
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
