use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Request as AxumRequest};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{Duration as ChronoDuration, Utc};
use smsg_core::{
    Cid, Gid, Group, Money, PasswordHash, RedactedSmppClientConfig, RedactedUser, SmppClientConfig,
    Uid, User,
};
use smsg_engine::{
    AuditEvent, EngineConfig, GatewayEngine, WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER,
    verify_webhook_signature,
};
use smsg_http::{
    HttpServerOptions, HttpTlsConfig, ReloadableHttpTls, TlsReloadRegistry, TlsReloadSummary,
    TrustedProxies, build_admin_router_with_options, build_legacy_router_with_options,
    build_metrics_router, build_rest_router_with_options, extract_client_ip, legacy_router,
    rest_router, serve_http_with_reloadable_tls, serve_http_with_tls, ui,
};
use smsg_router::{InterceptorRule, MtRoute, MtRouteKind};
use smsg_store::{
    ConfigStore, InterceptorDirection, InterceptorRecord, Ledger, MtRouteRecord, QuotaOp,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use tower::ServiceExt;

async fn spawn_mock_smsc() -> (u16, tokio::task::JoinHandle<()>) {
    use bytes::BytesMut;
    use smsg_smpp::{
        BindResp, CommandId, CommandStatus, Pdu, PduBody, PduHeader, SmppCodec, SubmitSmResp,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::codec::{Decoder, Encoder};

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
    cfg_override: Option<EngineConfig>,
    with_smsc: bool,
    http_bulk: bool,
) -> (
    TempDir,
    Arc<GatewayEngine>,
    Option<tokio::task::JoinHandle<()>>,
) {
    let dir = TempDir::new().expect("tempdir");
    let cfg = cfg_override.unwrap_or_else(|| EngineConfig {
        allow_private_webhooks: true,
        ..Default::default()
    });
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
    user.mt.authorizations.http_bulk = http_bulk;
    user.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
    user.mt.quotas.submit_sm_count = Some(100);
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
    conn.password = "InitialCarrierPass!1".into();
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
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(engine.connectors.is_bound(&cid), "mock SMSC should bind");
    }
    (dir, engine, smsc_handle)
}

async fn body_str(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn basic_auth(user: &str, pass: &str) -> String {
    format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{pass}")))
}

// ── 1. http_bulk enforcement, batch caps, schedule_at, SSRF & HMAC batch callbacks ──

#[tokio::test]
async fn sendbatch_and_v2_batch_enforce_http_bulk_independent_of_http_balance() {
    let (_dir, engine, smsc_h) = setup_engine(None, true, false).await;
    let app = rest_router(engine.clone());
    let auth = basic_auth("alice", "secret");

    // alice has http_bulk=false, http_balance=true -> BOTH batch endpoints must reject!
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "messages": [{ "to": "628111", "content": "bulk1" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // /v2/messages:batch must fail upfront before iterating (even with bogus JSON body).
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages:batch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from("not even valid json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let txt = body_str(r).await;
    assert!(
        txt.to_ascii_lowercase().contains("http_bulk")
            || txt.to_ascii_lowercase().contains("authorization"),
        "expected http_bulk authz error upfront, got {txt}"
    );

    // Now flip http_bulk=true AND http_balance=false -> batch endpoints MUST succeed
    // (proving /secure/sendbatch no longer checks get_balance!).
    let uid = Uid::new("u1").unwrap();
    let mut alice = engine.config_store.get_user(&uid).await.unwrap().unwrap();
    alice.mt.authorizations.http_bulk = true;
    alice.mt.authorizations.http_balance = false;
    engine.config_store.upsert_user(&alice).await.unwrap();
    engine.reload_snapshot().await.unwrap();

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "messages": [{ "to": "628111", "content": "bulk-ok" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages:batch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!([{ "to": "628111", "content": "v2-bulk-ok" }]).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
    assert_eq!(v["accepted"], 1);
    assert_eq!(v["failed"], 0);

    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
}

#[tokio::test]
async fn sendbatch_schedule_at_and_batch_caps_enforced() {
    let (_dir, engine, smsc_h) = setup_engine(None, true, true).await;
    let opts = HttpServerOptions {
        max_batch_recipients: 3,
        max_v2_batch_items: 3,
        max_concurrent_batches: 1,
        max_schedule_horizon: Duration::from_secs(3600),
        ..HttpServerOptions::default()
    };
    let app = build_rest_router_with_options(engine.clone(), opts);
    let auth = basic_auth("alice", "secret");

    // Malformed schedule_at -> 400 Bad Request (no longer silently sends immediately!).
    for bad_sched in ["not-a-date", "-5", "2026-99-99T00:00:00Z"] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/secure/sendbatch")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::from(
                        serde_json::json!({
                            "batch_config": { "schedule_at": bad_sched },
                            "messages": [{ "to": "628111", "content": "hi" }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for malformed schedule_at='{bad_sched}'"
        );
    }

    // Over-horizon schedule_at (relative secs & RFC3339) -> 400 Bad Request.
    let over_rfc = (Utc::now() + ChronoDuration::hours(2)).to_rfc3339();
    for over_sched in ["7200", over_rfc.as_str()] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/secure/sendbatch")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::from(
                        serde_json::json!({
                            "batch_config": { "schedule_at": over_sched },
                            "messages": [{ "to": "628111", "content": "hi" }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for over-horizon schedule_at='{over_sched}'"
        );
    }

    // Expanded recipients > max_batch_recipients (4 > 3) -> 400 Bad Request.
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "messages": [
                            { "to": ["6281", "6282", "6283", "6284"], "content": "too many" }
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // /v2/messages:batch > max_v2_batch_items (4 > 3) -> 400 Bad Request.
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages:batch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!([
                        { "to": "6281", "content": "1" },
                        { "to": "6282", "content": "2" },
                        { "to": "6283", "content": "3" },
                        { "to": "6284", "content": "4" }
                    ])
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Concurrent background batch semaphore cap (max_concurrent_batches = 1):
    // Schedule a 3s batch holding the sole permit, then immediately submit a second batch -> 429.
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": { "schedule_at": "3" },
                        "messages": [{ "to": "628111", "content": "scheduled" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    let r2 = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "messages": [{ "to": "628222", "content": "overflow" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);

    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
}

#[tokio::test]
async fn sendbatch_callbacks_are_hmac_signed_bounded_and_ssrf_protected() {
    let secret = "batch-hmac-secret-xyz";
    let cfg = EngineConfig {
        allow_private_webhooks: true,
        webhook_signing_secret: Some(secret.to_owned()),
        ..Default::default()
    };
    let (_dir, engine, smsc_h) = setup_engine(Some(cfg), true, true).await;

    #[derive(Debug, Clone)]
    struct CapturedCallback {
        query: String,
        sig: Option<String>,
        ts: Option<String>,
        traceparent: Option<String>,
    }

    let captured = Arc::new(Mutex::new(Vec::<CapturedCallback>::new()));
    let captured_cb = captured.clone();

    let cb_app = axum::Router::new().route(
        "/cb",
        get(move |req: AxumRequest| {
            let captured_cb = captured_cb.clone();
            async move {
                let query = req.uri().query().unwrap_or("").to_owned();
                let sig = req
                    .headers()
                    .get(WEBHOOK_SIGNATURE_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let ts = req
                    .headers()
                    .get(WEBHOOK_TIMESTAMP_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let traceparent = req
                    .headers()
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                captured_cb.lock().await.push(CapturedCallback {
                    query,
                    sig,
                    ts,
                    traceparent,
                });
                // Return a response larger than DEFAULT_WEBHOOK_ACK_MAX_BYTES to exercise bounded reading.
                "A".repeat(16 * 1024)
            }
        }),
    );

    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_port = cb_listener.local_addr().unwrap().port();
    let cb_task = tokio::spawn(async move {
        let _ = axum::serve(cb_listener, cb_app).await;
    });

    let app = rest_router(engine.clone());
    let auth = basic_auth("alice", "secret");
    let cb_url = format!("http://127.0.0.1:{cb_port}/cb");

    let r = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": {
                            "callback_url": cb_url,
                            "errback_url": cb_url
                        },
                        "messages": [
                            { "to": "628111", "content": "signed callback ok" }
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Wait for async batch callback delivery.
    for _ in 0..50 {
        if !captured.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let items = captured.lock().await.clone();
    assert_eq!(items.len(), 1, "expected 1 batch callback");
    let cb = &items[0];
    let ts: i64 = cb
        .ts
        .as_deref()
        .expect("X-Smsg-Timestamp header missing")
        .parse()
        .expect("timestamp must be integer");
    let sig = cb.sig.as_deref().expect("X-Smsg-Signature header missing");
    assert!(
        verify_webhook_signature(
            secret,
            ts,
            cb.query.as_bytes(),
            sig,
            Utc::now().timestamp(),
            60
        ),
        "HMAC signature verification failed for batch callback query={}",
        cb.query
    );
    assert!(cb.traceparent.is_some(), "traceparent should propagate");

    // Also verify SSRF protection blocks loopback callback when allow_private_webhooks=false.
    let ssrf_cfg = EngineConfig {
        allow_private_webhooks: false,
        ..Default::default()
    };
    let (_dir2, engine2, smsc_h2) = setup_engine(Some(ssrf_cfg), true, true).await;
    let app2 = rest_router(engine2.clone());
    let before = captured.lock().await.len();
    let r2 = app2
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": { "callback_url": cb_url },
                        "messages": [{ "to": "628111", "content": "ssrf blocked" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        captured.lock().await.len(),
        before,
        "loopback callback must be blocked by SSRF policy"
    );

    cb_task.abort();
    engine.shutdown().await;
    engine2.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
    if let Some(h) = smsc_h2 {
        h.abort();
    }
}

// ── 2. Admin API redaction & SMPP password preservation ──────────────────────

#[tokio::test]
async fn admin_api_redacts_secrets_and_preserves_smpp_password_on_put_patch_post() {
    let (_dir, engine, _h) = setup_engine(None, false, false).await;
    let app = smsg_http::admin_router(engine.clone(), Some("adm-tok".into()), false);
    let auth = "Bearer adm-tok";

    // POST /admin/users -> response omits password / hash
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/users")
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "uid": "u_redact",
                        "gid": "g1",
                        "username": "bob_redact",
                        "password": "PlainUserSecret!42"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let raw = body_str(r).await;
    assert!(!raw.contains("\"password\""));
    assert!(!raw.contains("PlainUserSecret!42"));
    assert!(!raw.contains("$argon2"));
    let _: RedactedUser = serde_json::from_str(&raw).unwrap();

    // GET /admin/users/{uid}, disable, enable -> all redacted
    for (method, uri) in [
        (Method::GET, "/admin/users/u_redact"),
        (Method::POST, "/admin/users/u_redact/disable"),
        (Method::POST, "/admin/users/u_redact/enable"),
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let txt = body_str(r).await;
        assert!(!txt.contains("\"password\""), "{uri} leaked password field");
        let _: RedactedUser = serde_json::from_str(&txt).unwrap();
    }

    // GET /admin/connectors/smpp & GET /admin/connectors/smpp/smsc1 -> redacted with password_set=true
    let r = app
        .clone()
        .oneshot(
            Request::get("/admin/connectors/smpp")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let list_raw = body_str(r).await;
    assert!(!list_raw.contains("\"password\""));
    assert!(!list_raw.contains("InitialCarrierPass!1"));
    let list: Vec<RedactedSmppClientConfig> = serde_json::from_str(&list_raw).unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].password_set);

    // PATCH with omitted password AND PATCH with empty "" password MUST preserve stored password.
    for patch_body in [
        serde_json::json!({ "port": 2778 }),
        serde_json::json!({ "port": 2779, "password": "" }),
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/admin/connectors/smpp/smsc1")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(patch_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let txt = body_str(r).await;
        assert!(!txt.contains("\"password\""));
        let view: RedactedSmppClientConfig = serde_json::from_str(&txt).unwrap();
        assert!(view.password_set);
        let stored = engine
            .config_store
            .get_smpp_connector(&Cid::new("smsc1").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.password.as_str(), "InitialCarrierPass!1");
    }

    // PUT /admin/connectors/smpp/smsc1 omitting password (using redacted JSON echoed back) preserves password!
    let mut put_val = serde_json::to_value(&list[0]).unwrap();
    put_val["port"] = serde_json::json!(2780);
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/connectors/smpp/smsc1")
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(put_val.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let txt = body_str(r).await;
    assert!(!txt.contains("\"password\""));
    assert!(!txt.contains("InitialCarrierPass!1"));
    let stored = engine
        .config_store
        .get_smpp_connector(&Cid::new("smsc1").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.port, 2780);
    assert_eq!(stored.password.as_str(), "InitialCarrierPass!1");

    // PUT with explicit "" password also preserves existing password.
    put_val["password"] = serde_json::json!("");
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/connectors/smpp/smsc1")
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(put_val.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let stored = engine
        .config_store
        .get_smpp_connector(&Cid::new("smsc1").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.password.as_str(), "InitialCarrierPass!1");

    // Start/stop responses also redact password.
    let r = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/connectors/smpp/smsc1/stop")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let txt = body_str(r).await;
    assert!(!txt.contains("\"password\""));
    assert!(!txt.contains("InitialCarrierPass!1"));

    engine.shutdown().await;
}

// ── 3. Trusted-proxy client IP extraction & Admin audit anti-spoofing ────────

#[tokio::test]
async fn trusted_proxy_ip_extraction_and_admin_audit_anti_spoofing() {
    let trusted = TrustedProxies::from_strings(["10.0.0.0/8", "127.0.0.1"]).unwrap();

    // 1. connect_info = None -> NEVER trust X-Forwarded-For or X-Real-IP.
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
    hdrs.insert("x-real-ip", "5.6.7.8".parse().unwrap());
    assert_eq!(extract_client_ip(None, &hdrs, trusted.as_slice()), None);

    // 2. Untrusted direct peer -> ignore forwarded headers.
    let direct_peer = SocketAddr::from(([203, 0, 113, 9], 40000));
    assert_eq!(
        extract_client_ip(Some(direct_peer), &hdrs, trusted.as_slice()),
        Some("203.0.113.9".parse::<IpAddr>().unwrap())
    );

    // 3. Trusted proxy -> rightmost untrusted IP wins even if attacker prepends spoofed IP.
    let proxy_peer = SocketAddr::from(([10, 0, 0, 5], 40001));
    let mut xff_hdrs = HeaderMap::new();
    xff_hdrs.insert(
        "x-forwarded-for",
        "198.51.100.1, 203.0.113.44, 10.0.0.9".parse().unwrap(),
    );
    assert_eq!(
        extract_client_ip(Some(proxy_peer), &xff_hdrs, trusted.as_slice()),
        Some("203.0.113.44".parse::<IpAddr>().unwrap())
    );

    // 4. Trusted proxy + invalid/spoofed non-IP string -> rejected, falls back to proxy peer IP.
    let mut bad_hdrs = HeaderMap::new();
    bad_hdrs.insert("x-forwarded-for", "spoofed-garbage-host".parse().unwrap());
    assert_eq!(
        extract_client_ip(Some(proxy_peer), &bad_hdrs, trusted.as_slice()),
        Some("10.0.0.5".parse::<IpAddr>().unwrap())
    );

    // 5. Trusted proxy + valid X-Real-IP when XFF absent.
    let mut real_ip_hdrs = HeaderMap::new();
    real_ip_hdrs.insert("x-real-ip", "198.51.100.77".parse().unwrap());
    assert_eq!(
        extract_client_ip(Some(proxy_peer), &real_ip_hdrs, trusted.as_slice()),
        Some("198.51.100.77".parse::<IpAddr>().unwrap())
    );

    // 6. Admin audit log rejects spoofed X-Forwarded-For from untrusted peer.
    let (_dir, engine, _h) = setup_engine(None, false, false).await;
    let app = smsg_http::admin_router(engine.clone(), Some("tok".into()), false);
    let mut req = Request::get("/admin/groups")
        .header(header::AUTHORIZATION, "Bearer wrong")
        .header("x-forwarded-for", "evil-spoofed-ip")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 42], 12345))));
    let r = app.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    let r = app
        .oneshot(
            Request::get("/admin/audit?limit=5")
                .header(header::AUTHORIZATION, "Bearer tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let events: Vec<AuditEvent> = serde_json::from_str(&body_str(r).await).unwrap();
    assert_eq!(events[0].source_ip.as_deref(), Some("198.51.100.42"));

    engine.shutdown().await;
}

// ── 4. Admin Bearer rate limiting & fixed-length SHA-256 comparison ──────────

#[tokio::test]
async fn admin_bearer_auth_rate_limits_failures_and_protects_audit_ring() {
    let (_dir, engine, _h) = setup_engine(None, false, false).await;
    let opts = HttpServerOptions {
        admin_auth_max_failures_per_min: 3,
        ..HttpServerOptions::default()
    };
    let app = build_admin_router_with_options(
        engine.clone(),
        Some("super-secret-admin-token".into()),
        false,
        opts,
    );

    let attacker_addr = SocketAddr::from(([198, 51, 100, 5], 50000));
    let other_addr = SocketAddr::from(([198, 51, 100, 99], 50001));

    // First 3 failures (varying token lengths) -> 401 Unauthorized.
    for bad_tok in ["x", "short", &"z".repeat(200)] {
        let mut req = Request::get("/admin/groups")
            .header(header::AUTHORIZATION, format!("Bearer {bad_tok}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(attacker_addr));
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // Subsequent 20 brute-force probes -> 429 Too Many Requests with Retry-After,
    // without flooding the audit ring buffer.
    for _ in 0..20 {
        let mut req = Request::get("/admin/groups")
            .header(header::AUTHORIZATION, "Bearer brute-guess")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(attacker_addr));
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r.headers().contains_key(header::RETRY_AFTER));
    }

    // Legitimate admin from a different IP still succeeds immediately.
    let mut ok_req = Request::get("/admin/audit?limit=100")
        .header(header::AUTHORIZATION, "Bearer super-secret-admin-token")
        .body(Body::empty())
        .unwrap();
    ok_req.extensions_mut().insert(ConnectInfo(other_addr));
    let r = app.oneshot(ok_req).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let events: Vec<AuditEvent> = serde_json::from_str(&body_str(r).await).unwrap();
    // Only 3 auth_denied + 1 auth_rate_limited (NOT 23!).
    assert_eq!(events.len(), 4, "audit ring must not be flooded by 429s");
    assert_eq!(events[0].event, "admin.auth_rate_limited");

    engine.shutdown().await;
}

// ── 5. Block body/query username & password override in REST & v2 ────────────

#[tokio::test]
async fn rest_and_v2_block_credential_overrides_while_legacy_still_works() {
    let (_dir, engine, smsc_h) = setup_engine(None, true, true).await;
    let rest_app = rest_router(engine.clone());
    let legacy_app = legacy_router(engine.clone());
    let auth = basic_auth("alice", "secret");

    // 1. /secure/rate query override -> 400
    let r = rest_app
        .clone()
        .oneshot(
            Request::get("/secure/rate?to=628111&username=other")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // 2. /secure/send body override -> 400
    let r = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/send")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "to": "628111",
                        "content": "hi",
                        "username": "bob",
                        "password": "evil"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // 3. /secure/sendbatch globals & messages[] override -> 400
    for payload in [
        serde_json::json!({
            "globals": { "username": "bob" },
            "messages": [{ "to": "628111", "content": "hi" }]
        }),
        serde_json::json!({
            "messages": [{ "to": "628111", "content": "hi", "password": "evil" }]
        }),
    ] {
        let r = rest_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/secure/sendbatch")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    // 4. /v2/messages body override -> 400
    let r = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "to": "628111",
                        "content": "hi",
                        "password": "evil"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // 5. /v2/messages:batch item override -> item rejected with 400
    let r = rest_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages:batch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!([
                        { "to": "628111", "content": "hi", "username": "bob" }
                    ])
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
    assert_eq!(v["accepted"], 0);
    assert_eq!(v["failed"], 1);
    assert_eq!(v["results"][0]["status"], 400);

    // 6. Legacy GET & POST /send with username/password still work normally.
    let r = legacy_app
        .clone()
        .oneshot(
            Request::get("/send?username=alice&password=secret&to=628111&content=ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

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
                        "to": "628111",
                        "content": "ok-post"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
}

// ── 6 & 7. UI security headers, metrics gating, /readyz, real counters, REST error accounting ──

#[tokio::test]
async fn metrics_gating_readyz_ui_headers_real_counters_and_rest_error_accounting() {
    let (_dir, engine, smsc_h) = setup_engine(None, true, true).await;

    // 1. Legacy router with expose_metrics = false -> /metrics returns 404.
    let gated_legacy = build_legacy_router_with_options(
        engine.clone(),
        HttpServerOptions {
            expose_metrics: false,
            ..HttpServerOptions::default()
        },
    );
    let r = gated_legacy
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Dedicated metrics router serves /metrics and /readyz.
    let metrics_app = build_metrics_router(engine.clone());
    let rest_app = rest_router(engine.clone());
    let admin_app = smsg_http::admin_router(engine.clone(), Some("tok".into()), false);

    // 2. /readyz returns 200 OK across Legacy, REST, Admin (unauthenticated), and Metrics routers.
    for app in [&gated_legacy, &rest_app, &admin_app, &metrics_app] {
        let r = app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // 3. UI security headers on Admin /ui.
    let ui_resp = admin_app
        .clone()
        .oneshot(Request::get("/ui").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    assert_eq!(
        ui_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert_eq!(
        ui_resp.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    assert_eq!(
        ui_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        ui::UI_CONTENT_SECURITY_POLICY
    );

    // 4. Send 1 valid message so smppc_last_seqNum advances, then trigger REST auth, charging,
    //    and interceptor errors to verify real Prometheus counters!
    let auth = basic_auth("alice", "secret");
    let r = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/send")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "count seq" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // REST auth error -> increments httpapi_auth_error_count
    let bad_auth = basic_auth("alice", "wrong-pass");
    let r = rest_app
        .clone()
        .oneshot(
            Request::get("/secure/balance")
                .header(header::AUTHORIZATION, &bad_auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Trigger charging error via REST (zero live ledger balance on paid 0.05 route).
    let uid = Uid::new("u1").unwrap();
    engine
        .ledger
        .apply_quota_change(&uid, QuotaOp::SetBalance(Some(Money::from_micros(0))))
        .await
        .unwrap();
    let r = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/send")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "no funds" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Trigger interceptor error via REST (MT interceptor returning 500 -> InterceptorFailed).
    let err_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let err_port = err_listener.local_addr().unwrap().port();
    let err_srv = tokio::spawn(async move {
        let srv = axum::Router::new().route(
            "/intercept",
            axum::routing::post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        );
        let _ = axum::serve(err_listener, srv).await;
    });
    let int_rule = InterceptorRule {
        order: 0,
        filters: vec![],
        url: format!("http://127.0.0.1:{err_port}/intercept"),
        timeout_ms: 2000,
        fail_open: false,
    };
    engine
        .config_store
        .upsert_interceptor(&InterceptorRecord {
            order: 0,
            direction: InterceptorDirection::Mt,
            kind: "webhook".into(),
            payload_json: serde_json::to_string(&int_rule).unwrap(),
        })
        .await
        .unwrap();
    engine.reload_snapshot().await.unwrap();

    let r = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/send")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "intercept fail" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(r.status().is_client_error() || r.status().is_server_error());

    // Scrape /metrics and assert non-zero real counters!
    let m_resp = metrics_app
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(m_resp.status(), StatusCode::OK);
    let m_txt = body_str(m_resp).await;

    let parse_metric = |metric_line_prefix: &str| -> u64 {
        m_txt
            .lines()
            .find_map(|line| {
                line.strip_prefix(metric_line_prefix)
                    .and_then(|rest| rest.trim().parse::<u64>().ok())
            })
            .unwrap_or_else(|| panic!("missing metric '{metric_line_prefix}' in:\n{m_txt}"))
    };

    assert!(
        parse_metric("httpapi_auth_error_count ") >= 1,
        "REST auth error must increment httpapi_auth_error_count"
    );
    assert!(
        parse_metric("httpapi_charging_error_count ") >= 1,
        "charging error must increment httpapi_charging_error_count"
    );
    assert!(
        parse_metric("httpapi_interceptor_error_count ") >= 1,
        "interceptor error must increment httpapi_interceptor_error_count"
    );
    assert!(
        parse_metric("smppc_last_seqNum{cid=\"smsc1\"} ") >= 1,
        "smppc_last_seqNum must reflect real SMPP PDU activity"
    );

    // /admin/stats also reports charging_error_count & interceptor_error_count.
    let s_resp = admin_app
        .clone()
        .oneshot(
            Request::get("/admin/stats")
                .header(header::AUTHORIZATION, "Bearer tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s_resp.status(), StatusCode::OK);
    let stats_json: serde_json::Value = serde_json::from_str(&body_str(s_resp).await).unwrap();
    assert!(stats_json["http"]["charging_error_count"].as_u64().unwrap() >= 1);
    assert!(
        stats_json["http"]["interceptor_error_count"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // After engine.shutdown(), /readyz returns 503 Service Unavailable.
    err_srv.abort();
    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }

    let r_after = gated_legacy
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_after.status(), StatusCode::SERVICE_UNAVAILABLE);
}

// ── 8. Body limits, timeouts & native rustls TLS with ConnectInfo ────────────

#[tokio::test]
async fn http_body_limit_and_native_rustls_tls_with_connect_info() {
    let (_dir, engine, _h) = setup_engine(None, false, false).await;

    // 1. Body limit enforcement -> 413 Payload Too Large.
    let small_opts = HttpServerOptions {
        max_body_bytes: 64,
        ..HttpServerOptions::default()
    };
    let rest_limited = build_rest_router_with_options(engine.clone(), small_opts);
    let r = rest_limited
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/send")
                .header(header::AUTHORIZATION, basic_auth("alice", "secret"))
                .body(Body::from("x".repeat(256)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 1b. Request timeout enforcement -> 408 Request Timeout when handler exceeds request_timeout.
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_port = slow_listener.local_addr().unwrap().port();
    let slow_srv = tokio::spawn(async move {
        let srv = axum::Router::new().route(
            "/slow-intercept",
            axum::routing::post(|| async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                StatusCode::OK
            }),
        );
        let _ = axum::serve(slow_listener, srv).await;
    });
    engine
        .config_store
        .upsert_interceptor(&InterceptorRecord {
            order: 0,
            direction: InterceptorDirection::Mt,
            kind: "webhook".into(),
            payload_json: serde_json::to_string(&InterceptorRule {
                order: 0,
                filters: vec![],
                url: format!("http://127.0.0.1:{slow_port}/slow-intercept"),
                timeout_ms: 2000,
                fail_open: false,
            })
            .unwrap(),
        })
        .await
        .unwrap();
    engine.reload_snapshot().await.unwrap();

    let timeout_rest = build_rest_router_with_options(
        engine.clone(),
        HttpServerOptions {
            request_timeout: Some(Duration::from_millis(50)),
            ..HttpServerOptions::default()
        },
    );
    let r = timeout_rest
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/send")
                .header(header::AUTHORIZATION, basic_auth("alice", "secret"))
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "slow" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::REQUEST_TIMEOUT);
    slow_srv.abort();

    // 2. Native rustls TLS server using rcgen self-signed cert + real ConnectInfo<SocketAddr>.
    let cert_dir = TempDir::new().unwrap();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    let cert_path = cert_dir.path().join("server.crt");
    let key_path = cert_dir.path().join("server.key");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let tls_cfg = HttpTlsConfig::new(&cert_path, &key_path);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let admin_app = build_admin_router_with_options(
        engine.clone(),
        Some("tls-secret".into()),
        false,
        HttpServerOptions::default(),
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        serve_http_with_tls(listener, admin_app, &tls_cfg, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let reqwest_cert = reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest_cert)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Unauthenticated /readyz over HTTPS -> 200 OK
    let ready_resp = client
        .get(format!("https://127.0.0.1:{}/readyz", addr.port()))
        .send()
        .await
        .expect("HTTPS /readyz request");
    assert_eq!(ready_resp.status(), reqwest::StatusCode::OK);

    // Trigger an audited write over HTTPS, then verify ConnectInfo captured real peer 127.0.0.1!
    let grp_resp = client
        .post(format!("https://127.0.0.1:{}/admin/groups", addr.port()))
        .header(header::AUTHORIZATION, "Bearer tls-secret")
        .json(&serde_json::json!({ "gid": "tls_grp" }))
        .send()
        .await
        .expect("HTTPS POST /admin/groups");
    assert_eq!(grp_resp.status(), reqwest::StatusCode::OK);

    let audit_resp = client
        .get(format!(
            "https://127.0.0.1:{}/admin/audit?limit=5",
            addr.port()
        ))
        .header(header::AUTHORIZATION, "Bearer tls-secret")
        .send()
        .await
        .expect("HTTPS GET /admin/audit");
    assert_eq!(audit_resp.status(), reqwest::StatusCode::OK);
    let events: Vec<AuditEvent> = audit_resp.json().await.unwrap();
    assert_eq!(events[0].event, "group.upsert");
    assert_eq!(
        events[0].source_ip.as_deref(),
        Some("127.0.0.1"),
        "TlsListener must propagate real ConnectInfo<SocketAddr>"
    );

    let _ = shutdown_tx.send(());
    let serve_res = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("TLS server should shut down promptly")
        .expect("TLS server task panicked");
    assert!(serve_res.is_ok());

    engine.shutdown().await;
}

#[tokio::test]
async fn http_tls_hot_reload_via_admin_endpoint_and_file_watcher() {
    let dir = TempDir::new().unwrap();
    let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
        .await
        .unwrap();

    let cert_dir = TempDir::new().unwrap();
    let cert_path = cert_dir.path().join("admin.crt");
    let key_path = cert_dir.path().join("admin.key");

    let cert1 =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert2 =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert3 =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();

    std::fs::write(&cert_path, cert1.cert.pem()).unwrap();
    std::fs::write(&key_path, cert1.key_pair.serialize_pem()).unwrap();

    let tls_cfg = HttpTlsConfig::new(&cert_path, &key_path);
    let reloadable = ReloadableHttpTls::from_config(&tls_cfg).unwrap();
    let registry = Arc::new(TlsReloadRegistry::new());
    registry.register_http("admin_http", &tls_cfg, reloadable.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let admin_app = build_admin_router_with_options(
        engine.clone(),
        Some("reload-token".into()),
        false,
        HttpServerOptions {
            tls_reload_registry: Some(registry.clone()),
            ..HttpServerOptions::default()
        },
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        serve_http_with_reloadable_tls(listener, admin_app, reloadable, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let build_client = |pem: &str| {
        let ca = reqwest::Certificate::from_pem(pem.as_bytes()).unwrap();
        reqwest::Client::builder()
            .add_root_certificate(ca)
            .tls_built_in_root_certs(false)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    };

    let client1 = build_client(&cert1.cert.pem());
    let client2 = build_client(&cert2.cert.pem());
    let client3 = build_client(&cert3.cert.pem());
    let base_url = format!("https://127.0.0.1:{}", addr.port());

    // 1. Before reload: client1 succeeds, client2 fails verification, unauth reload returns 401.
    assert_eq!(
        client1
            .get(format!("{base_url}/readyz"))
            .send()
            .await
            .expect("client1 readyz")
            .status(),
        reqwest::StatusCode::OK
    );
    assert!(
        client2
            .get(format!("{base_url}/readyz"))
            .send()
            .await
            .is_err(),
        "client2 must fail before reload"
    );
    assert_eq!(
        client1
            .post(format!("{base_url}/admin/tls/reload"))
            .send()
            .await
            .expect("unauth reload")
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 2. Swap cert1 -> cert2 on disk and trigger POST /admin/tls/reload.
    std::fs::write(&cert_path, cert2.cert.pem()).unwrap();
    std::fs::write(&key_path, cert2.key_pair.serialize_pem()).unwrap();

    let reload_resp = client1
        .post(format!("{base_url}/admin/tls/reload"))
        .header(header::AUTHORIZATION, "Bearer reload-token")
        .send()
        .await
        .expect("POST /admin/tls/reload");
    assert_eq!(reload_resp.status(), reqwest::StatusCode::OK);
    let summary: TlsReloadSummary = reload_resp.json().await.unwrap();
    assert_eq!(summary.status, "ok");
    assert_eq!(summary.total, 1);
    assert_eq!(summary.reloaded, 1);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.listeners[0].listener, "admin_http");
    assert!(summary.listeners[0].reloaded);
    assert!(summary.listeners[0].error.is_none());

    // 3. New connection trusting cert2 succeeds; fresh client trusting only cert1 fails!
    assert_eq!(
        client2
            .get(format!("{base_url}/readyz"))
            .send()
            .await
            .expect("client2 readyz after reload")
            .status(),
        reqwest::StatusCode::OK
    );
    let fresh_client1 = build_client(&cert1.cert.pem());
    assert!(
        fresh_client1
            .get(format!("{base_url}/readyz"))
            .send()
            .await
            .is_err(),
        "new connection trusting only cert1 must fail after hot-reload to cert2"
    );

    // 4. Corrupt cert on disk: reload returns 500 with error detail, keeps cert2 active!
    std::fs::write(&cert_path, b"corrupt pem data").unwrap();
    let bad_resp = client2
        .post(format!("{base_url}/admin/tls/reload"))
        .header(header::AUTHORIZATION, "Bearer reload-token")
        .send()
        .await
        .expect("POST /admin/tls/reload with bad cert");
    assert_eq!(
        bad_resp.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    let bad_summary: TlsReloadSummary = bad_resp.json().await.unwrap();
    assert_eq!(bad_summary.status, "error");
    assert_eq!(bad_summary.reloaded, 0);
    assert_eq!(bad_summary.failed, 1);
    assert!(bad_summary.listeners[0].error.is_some());

    let fresh_client2 = build_client(&cert2.cert.pem());
    assert_eq!(
        fresh_client2
            .get(format!("{base_url}/readyz"))
            .send()
            .await
            .expect("cert2 must remain active after failed reload")
            .status(),
        reqwest::StatusCode::OK
    );

    // 5. Periodic file watcher automatically detects cert3 on disk and hot-reloads!
    let watcher_cancel = tokio_util::sync::CancellationToken::new();
    let watcher_task = registry.spawn_watcher(Duration::from_millis(60), watcher_cancel.clone());

    std::fs::write(&cert_path, cert3.cert.pem()).unwrap();
    std::fs::write(&key_path, cert3.key_pair.serialize_pem()).unwrap();

    let mut observed_cert3 = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Ok(resp) = client3.get(format!("{base_url}/readyz")).send().await
            && resp.status() == reqwest::StatusCode::OK
        {
            observed_cert3 = true;
            break;
        }
    }
    assert!(
        observed_cert3,
        "TLS periodic file watcher must automatically hot-reload cert3"
    );

    watcher_cancel.cancel();
    let _ = watcher_task.await;
    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server shutdown")
        .expect("server join");
    engine.shutdown().await;
}

#[tokio::test]
async fn admin_smpp_connector_interface_version_crud_and_patch() {
    let dir = TempDir::new().unwrap();
    let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
        .await
        .unwrap();
    let app = build_admin_router_with_options(
        engine.clone(),
        Some("tok".into()),
        false,
        HttpServerOptions::default(),
    );

    // Create connector with interface_version = 0x50 (80)
    let mut cfg = SmppClientConfig::new(Cid::new("smsc_v5").unwrap(), "127.0.0.1", 2775);
    cfg.enabled = false;
    cfg.interface_version = Some(0x50);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/connectors/smpp")
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&cfg).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let created: RedactedSmppClientConfig =
        serde_json::from_slice(&to_bytes(resp.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(created.interface_version, Some(0x50));

    // PATCH interface_version to 52 (0x34)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/admin/connectors/smpp/smsc_v5")
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"interface_version": 52}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let patched: RedactedSmppClientConfig =
        serde_json::from_slice(&to_bytes(resp.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(patched.interface_version, Some(0x34));

    // PATCH interface_version to null resets to None (default 0x34)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/admin/connectors/smpp/smsc_v5")
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"interface_version": null}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let reset: RedactedSmppClientConfig =
        serde_json::from_slice(&to_bytes(resp.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(reset.interface_version, None);

    // Invalid interface_version on PATCH is rejected (422 Unprocessable Entity from Json extractor)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/admin/connectors/smpp/smsc_v5")
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"interface_version": 99}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status().is_client_error(),
        "invalid interface_version PATCH must be rejected with 4xx, got {}",
        resp.status()
    );

    // Invalid interface_version on POST is rejected with 400 Bad Request
    let mut bad_json = serde_json::to_value(&cfg).unwrap();
    bad_json["interface_version"] = serde_json::json!(99);
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/connectors/smpp")
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&bad_json).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    engine.shutdown().await;
}

// ── C2: /secure/sendbatch memory cap, permit-first, lazy Arc templates & cancel-aware worker ──

#[tokio::test]
async fn sendbatch_rejects_oversized_content_hex_content_and_memory_cap() {
    let (_dir, engine, smsc_h) = setup_engine(None, false, true).await;
    let opts = HttpServerOptions {
        max_concurrent_batches: 4,
        ..HttpServerOptions::default()
    };
    let app = build_rest_router_with_options(engine.clone(), opts);
    let auth = basic_auth("alice", "secret");

    // 1. globals.content > 64 KiB (65_537 bytes) -> 400 Bad Request before expansion.
    let over_content = "A".repeat(65_537);
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "globals": { "content": over_content },
                        "messages": [{ "to": ["6281", "6282"] }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "globals.content > 64 KiB must be rejected with 400"
    );

    // 2. globals.hex_content > 128 KiB (131_073 bytes) -> 400 Bad Request before expansion.
    let over_hex = "41".repeat(65_536) + "4";
    assert_eq!(over_hex.len(), 131_073);
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "globals": { "hex_content": over_hex },
                        "messages": [{ "to": "6281" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "globals.hex_content > 128 KiB must be rejected with 400"
    );

    // 3. Per-message content > 64 KiB -> 400 Bad Request.
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "messages": [{ "to": "6281", "content": over_content }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "per-message content > 64 KiB must be rejected with 400"
    );

    // 4. Per-message hex-content > 128 KiB -> 400 Bad Request.
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "messages": [{ "to": "6281", "hex-content": over_hex }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "per-message hex-content > 128 KiB must be rejected with 400"
    );

    // 5. Memory amplification via many per-message overrides cloning a 64 KiB global template
    // (300 * 64 KiB ~= 19.2 MiB > 16 MiB cap) -> 400 Bad Request.
    let max_content = "B".repeat(65_536);
    let override_msgs: Vec<_> = (0..300)
        .map(|i| serde_json::json!({ "to": format!("6280000{i:04}"), "priority": 1 }))
        .collect();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "globals": { "content": max_content },
                        "messages": override_msgs
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "estimated batch memory > 16 MiB must be rejected with 400"
    );

    // 6. Exact boundary: globals.content == 64 KiB and globals.hex_content == 128 KiB succeed.
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": { "schedule_at": "60" },
                        "globals": { "content": max_content },
                        "messages": [{ "to": "6281" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "exact 64 KiB globals.content should be accepted"
    );

    let max_hex = "41".repeat(65_536);
    assert_eq!(max_hex.len(), 131_072);
    let r = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": { "schedule_at": "60" },
                        "globals": { "hex_content": max_hex },
                        "messages": [{ "to": "6281" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "exact 128 KiB globals.hex_content should be accepted"
    );

    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
}

#[tokio::test]
async fn sendbatch_returns_429_before_parsing_messages_when_semaphore_saturated() {
    let (_dir, engine, smsc_h) = setup_engine(None, false, true).await;
    let opts = HttpServerOptions {
        max_concurrent_batches: 1,
        ..HttpServerOptions::default()
    };
    let app = build_rest_router_with_options(engine.clone(), opts);
    let auth = basic_auth("alice", "secret");

    // Hold the single batch permit via a scheduled batch.
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": { "schedule_at": "30" },
                        "messages": [{ "to": "628111", "content": "holder" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // Even malformed JSON or invalid empty messages must return 429 (not 400),
    // proving batch_semaphore is acquired BEFORE parsing/expanding payload.messages.
    for body in [
        "{not-even-valid-json",
        r#"{"messages": []}"#,
        r#"{"batch_config": {"schedule_at": "invalid"}, "messages": [{"to": "6282"}]}"#,
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/secure/sendbatch")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "saturated batch_semaphore must return 429 before parsing payload: {body}"
        );
    }

    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
}

#[tokio::test]
async fn sendbatch_10000_recipients_arc_shared_template_succeeds_and_dispatches() {
    let (_dir, engine, smsc_h) = setup_engine(None, true, true).await;
    let opts = HttpServerOptions {
        max_batch_recipients: 10_000,
        max_concurrent_batches: 4,
        ..HttpServerOptions::default()
    };
    let app = build_rest_router_with_options(engine.clone(), opts);
    let auth = basic_auth("alice", "secret");

    // 1. 10,000 recipients in a single `to` array sharing a 64 KiB global template.
    // Without Arc sharing this would eagerly allocate ~640 MiB.
    let shared_content = "X".repeat(65_536);
    let recipients: Vec<String> = (0..10_000).map(|i| format!("628100{i:05}")).collect();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": { "schedule_at": "60" },
                        "globals": { "from": "Brand", "content": shared_content },
                        "messages": [{ "to": recipients }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
    assert_eq!(v["data"]["messageCount"], 10_000);

    // 2. 10,000 separate message objects with no per-message overrides reuse the shared Arc<MtSubmitRequest>.
    let single_msgs: Vec<_> = (0..10_000)
        .map(|i| serde_json::json!({ "to": format!("628200{i:05}") }))
        .collect();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": { "schedule_at": "60" },
                        "globals": { "from": "Brand", "content": shared_content },
                        "messages": single_msgs
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
    assert_eq!(v["data"]["messageCount"], 10_000);

    // 3. Live dispatch with lazy materialization: 40 shared-template recipients + 10 overridden recipients.
    let live_shared: Vec<String> = (0..40).map(|i| format!("628300{i:05}")).collect();
    let live_overridden: Vec<String> = (0..10).map(|i| format!("628400{i:05}")).collect();
    let r = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "globals": { "from": "Brand", "content": "hello shared" },
                        "messages": [
                            { "to": live_shared },
                            { "to": live_overridden, "content": "hello custom" }
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
    assert_eq!(v["data"]["messageCount"], 50);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while engine
        .http_stats
        .send_success_count
        .load(std::sync::atomic::Ordering::Relaxed)
        < 50
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for lazy batch dispatch (succeeded={})",
            engine
                .http_stats
                .send_success_count
                .load(std::sync::atomic::Ordering::Relaxed)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        engine
            .http_stats
            .send_success_count
            .load(std::sync::atomic::Ordering::Relaxed),
        50
    );

    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
}

#[tokio::test]
async fn sendbatch_cancel_exits_sleeping_schedule_at_and_releases_permit() {
    let (_dir, engine, smsc_h) = setup_engine(None, false, true).await;
    let opts = HttpServerOptions {
        max_concurrent_batches: 1,
        ..HttpServerOptions::default()
    };
    let app = build_rest_router_with_options(engine.clone(), opts);
    let auth = basic_auth("alice", "secret");

    // Submit a batch sleeping for 1 hour holding the sole semaphore permit.
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "batch_config": { "schedule_at": "3600" },
                        "messages": [{ "to": "628111", "content": "sleeping" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // Confirm permit is currently saturated (returns 429).
    let probe_before = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(r#"{"messages": []}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(probe_before.status(), StatusCode::TOO_MANY_REQUESTS);

    // Trigger gateway cancellation: sleeping schedule_at task must exit immediately and release permit.
    engine.cancel.cancel();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut released = false;
    while tokio::time::Instant::now() < deadline {
        let probe_after = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/secure/sendbatch")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::from(r#"{"messages": []}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        if probe_after.status() == StatusCode::BAD_REQUEST {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        released,
        "engine.cancel.cancel() must immediately exit sleeping schedule_at batch and release batch_semaphore permit"
    );
    assert_eq!(
        engine
            .http_stats
            .send_count
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "cancelled sleeping batch must not submit any messages"
    );

    // Also verify immediate (non-scheduled) batch respects already-cancelled engine token in dispatch loop.
    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/sendbatch")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from(
                    serde_json::json!({
                        "messages": [{ "to": ["6281", "6282", "6283"], "content": "cancelled-dispatch" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut dispatch_released = false;
    while tokio::time::Instant::now() < deadline {
        let probe = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/secure/sendbatch")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::from(r#"{"messages": []}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        if probe.status() == StatusCode::BAD_REQUEST {
            dispatch_released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        dispatch_released,
        "cancelled dispatch loop must exit immediately and release batch_semaphore permit"
    );
    assert_eq!(
        engine
            .http_stats
            .send_count
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "cancelled dispatch loop must not submit any messages"
    );

    engine.shutdown().await;
    if let Some(h) = smsc_h {
        h.abort();
    }
}
