use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::BytesMut;
use chrono::{Duration as ChronoDuration, Utc};
use compact_str::CompactString;
use smsg_core::{Cid, Gid, Group, Money, PasswordHash, SmppClientConfig, Uid, User};
use smsg_engine::{CdrConfig, EngineConfig, GatewayEngine};
use smsg_http::{admin_router, legacy_router, rest_router};
use smsg_router::{MtRoute, MtRouteKind};
use smsg_smpp::{
    BindResp, CommandId, CommandStatus, Pdu, PduBody, PduHeader, SmppCodec, SubmitSmResp,
};
use smsg_store::{CdrStore, ConfigStore, MtRouteRecord, SubmitLogUpsert};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::codec::{Decoder, Encoder};
use tower::ServiceExt;
use uuid::Uuid;

async fn spawn_mock_smsc() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut codec = SmppCodec::default();
                let mut inp = BytesMut::with_capacity(4096);
                let mut out = BytesMut::with_capacity(4096);
                let mut seq = 1u64;
                loop {
                    match stream.read_buf(&mut inp).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    while let Ok(Some(pdu)) = codec.decode(&mut inp) {
                        let resp = match pdu.header.command_id {
                            CommandId::BindTransceiver => Some(Pdu {
                                header: PduHeader::new(
                                    CommandId::BindTransceiverResp,
                                    CommandStatus::EsmeRok,
                                    pdu.header.sequence_number,
                                ),
                                body: PduBody::BindResp(BindResp {
                                    system_id: "mock".into(),
                                    tlvs: Default::default(),
                                }),
                            }),
                            CommandId::SubmitSm => {
                                let id = format!("{seq:x}");
                                seq += 1;
                                Some(Pdu {
                                    header: PduHeader::new(
                                        CommandId::SubmitSmResp,
                                        CommandStatus::EsmeRok,
                                        pdu.header.sequence_number,
                                    ),
                                    body: PduBody::SubmitSmResp(SubmitSmResp {
                                        message_id: id.into(),
                                        tlvs: Default::default(),
                                    }),
                                })
                            }
                            CommandId::Unbind => Some(Pdu {
                                header: PduHeader::new(
                                    CommandId::UnbindResp,
                                    CommandStatus::EsmeRok,
                                    pdu.header.sequence_number,
                                ),
                                body: PduBody::Empty,
                            }),
                            _ => None,
                        };
                        if let Some(r) = resp {
                            codec.encode(&r, &mut out).unwrap();
                            let _ = stream.write_all(&out).await;
                            out.clear();
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn setup_engine(
    cdr_cfg: CdrConfig,
    log_privacy: bool,
    with_smsc: bool,
) -> (
    TempDir,
    Arc<GatewayEngine>,
    Option<tokio::task::JoinHandle<()>>,
) {
    let dir = TempDir::new().expect("tempdir");
    let cfg = EngineConfig {
        jasmin_rest_quirks: false,
        allow_private_webhooks: true,
        log_privacy,
        cdr: cdr_cfg,
        ..Default::default()
    };
    let engine = GatewayEngine::open(dir.path(), cfg)
        .await
        .expect("open engine");

    let gid = Gid::new("g1").unwrap();
    engine
        .config_store
        .upsert_group(&Group::new(gid.clone()))
        .await
        .unwrap();

    let mut user = User::new(
        Uid::new("u1").unwrap(),
        gid,
        "alice",
        PasswordHash::from_legacy_md5_plain("secret"),
    );
    user.mt.quotas.balance = Some(Money::from_f64_rounded(50.0));
    user.mt.quotas.submit_sm_count = Some(500);
    engine.config_store.upsert_user(&user).await.unwrap();

    let (port, smsc_handle) = if with_smsc {
        let (p, h) = spawn_mock_smsc().await;
        (p, Some(h))
    } else {
        (19999, None)
    };

    let cid = Cid::new("smsc1").unwrap();
    let mut conn = SmppClientConfig::new(cid.clone(), "127.0.0.1", port);
    conn.enabled = with_smsc;
    engine
        .config_store
        .upsert_smpp_connector(&conn)
        .await
        .unwrap();

    let route = MtRoute {
        order: 0,
        filters: vec![],
        kind: MtRouteKind::Default(cid.clone()),
        rate: Money::from_f64_rounded(0.05),
    };
    engine
        .config_store
        .upsert_mt_route(&MtRouteRecord {
            order: 0,
            kind: "mt_route".into(),
            payload_json: serde_json::to_string(&route).unwrap(),
        })
        .await
        .unwrap();

    engine.reload_snapshot().await.unwrap();
    if with_smsc {
        for _ in 0..50 {
            if engine.connectors.is_bound(&cid) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(engine.connectors.is_bound(&cid), "mock SMSC should bind");
    }
    (dir, engine, smsc_handle)
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).expect("valid JSON body")
}

#[tokio::test]
async fn admin_logs_auth_and_disabled_store_behavior() {
    let (_dir, engine, _h) = setup_engine(CdrConfig::default(), true, false).await;
    let app = admin_router(engine.clone(), Some("tok123".into()), false);

    for uri in [
        "/admin/logs",
        "/admin/analytics/summary",
        "/admin/analytics/daily",
    ] {
        let unauth = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let ok = app
            .clone()
            .oneshot(
                Request::get(uri)
                    .header(header::AUTHORIZATION, "Bearer tok123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let body = body_json(ok).await;
        assert_eq!(body["store_enabled"], false);
    }

    engine.shutdown().await;
}

#[tokio::test]
async fn http_client_ref_propagation_and_admin_logs_analytics_endpoints() {
    let (_dir, engine, smsc_h) = setup_engine(
        CdrConfig {
            enabled: true,
            store_enabled: true,
            log_body: true,
            ..Default::default()
        },
        true,
        true,
    )
    .await;

    let legacy_app = legacy_router(engine.clone());
    let rest_app = rest_router(engine.clone());
    let admin_app = admin_router(engine.clone(), Some("admin-tok".into()), false);
    let basic = format!("Basic {}", BASE64_STANDARD.encode("alice:secret"));
    let auth = "Bearer admin-tok";

    // 1. Legacy GET /send with client_ref
    let r = legacy_app
        .clone()
        .oneshot(
            Request::get(
                "/send?username=alice&password=secret&to=6281110001&content=hello+legacy&client_ref=ref-legacy",
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // 2. Legacy POST /send JSON with campaign_id alias
    let r = legacy_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/send")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": "alice",
                        "password": "secret",
                        "to": "6281110002",
                        "content": "hello post",
                        "campaign_id": "camp-post"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // 3. REST POST /secure/send with campaign_id
    let r = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/send")
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, &basic)
                .body(Body::from(
                    serde_json::json!({
                        "to": "6281110003",
                        "content": "hello rest",
                        "campaign_id": "camp-rest"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // 4. v2 POST /v2/messages with client_ref
    let r = rest_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, &basic)
                .body(Body::from(
                    serde_json::json!({
                        "to": "6281110004",
                        "content": "hello v2",
                        "client_ref": "camp-v2"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);

    // Wait for mock SMSC to ACK all 4 messages and flush CDR pipeline.
    for _ in 0..100 {
        engine.cdr.flush().await;
        let resp = admin_app
            .clone()
            .oneshot(
                Request::get("/admin/logs?status=ESME_ROK")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let v = body_json(resp).await;
        if v["total"].as_u64() == Some(4) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Verify all 4 client_ref + source_connector combinations in GET /admin/logs
    for (client_ref, expected_src, expected_dst) in [
        ("ref-legacy", "http", "6281110001"),
        ("camp-post", "http", "6281110002"),
        ("camp-rest", "rest", "6281110003"),
        ("camp-v2", "v2", "6281110004"),
    ] {
        let resp = admin_app
            .clone()
            .oneshot(
                Request::get(format!("/admin/logs?client_ref={client_ref}"))
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        assert_eq!(body["store_enabled"], true);
        assert_eq!(body["total"], 1, "missing log for {client_ref}");
        let item = &body["items"][0];
        assert_eq!(item["source_connector"], expected_src);
        assert_eq!(item["destination_addr"], expected_dst);
        assert_eq!(item["status"], "ESME_ROK");
        assert_eq!(item["status_code"], "0x00000000");
        assert_eq!(item["trials"], 1);
        // log_privacy = true ensures body is redacted
        assert!(
            item["short_message"]
                .as_str()
                .is_some_and(|s| s.starts_with("** ") && s.ends_with(" byte content **"))
        );
    }

    // Seed an older day row directly in store to verify multi-day analytics + date filtering.
    let store = engine.cdr.store().expect("cdr store").clone();
    let yesterday = Utc::now() - ChronoDuration::days(1);
    store
        .upsert_submit_log(&SubmitLogUpsert {
            msg_id: Uuid::now_v7(),
            server_msgid: Some(CompactString::new("OLD-1")),
            client_ref: Some(CompactString::new("camp-v2")),
            uid: Some(CompactString::new("u1")),
            gid: Some(CompactString::new("g1")),
            source_connector: CompactString::new("v2"),
            routed_cid: Some(CompactString::new("smsc1")),
            source_addr: CompactString::new("ACME"),
            destination_addr: CompactString::new("6289999999"),
            parts: 1,
            unit_rate_micros: 50_000,
            total_charge_micros: 50_000,
            short_message: None,
            status: CompactString::new("DELIVRD"),
            status_code: Some(CompactString::new("0x00000000")),
            dlr_err: Some(CompactString::new("000")),
            trials: 1,
            increment_trials: false,
            tags: vec![],
            ts: yesterday,
        })
        .await
        .unwrap();

    // GET /admin/analytics/summary
    let resp = admin_app
        .clone()
        .oneshot(
            Request::get("/admin/analytics/summary?gid=g1&uid=u1")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let summary = body_json(resp).await;
    assert_eq!(summary["store_enabled"], true);
    assert_eq!(summary["total_messages"], 5);
    assert_eq!(summary["delivered"], 1);
    assert_eq!(summary["sent"], 4);
    assert_eq!(summary["failed"], 0);
    assert_eq!(summary["total_charge_micros"], 250_000);

    // GET /admin/analytics/daily
    let resp = admin_app
        .clone()
        .oneshot(
            Request::get("/admin/analytics/daily?gid=g1")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let daily = body_json(resp).await;
    assert_eq!(daily["store_enabled"], true);
    let days = daily["days"].as_array().unwrap();
    assert_eq!(days.len(), 2);
    assert_eq!(days[0]["total_messages"], 1);
    assert_eq!(days[0]["delivered"], 1);
    assert_eq!(days[1]["total_messages"], 4);
    assert_eq!(days[1]["sent"], 4);

    // Invalid timestamp -> 400 Bad Request
    let bad = admin_app
        .oneshot(
            Request::get("/admin/logs?from=not-a-date")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
}
