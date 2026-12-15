use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::BytesMut;
use compact_str::CompactString;
use serde_json::Value;
use smsg_core::{Cid, Gid, Group, Money, PasswordHash, SmppClientConfig, Uid, User};
use smsg_engine::{CdrConfig, EngineConfig, GatewayEngine};
use smsg_http::{admin_router, legacy_router, openapi, rest_router};
use smsg_router::{MtRoute, MtRouteKind};
use smsg_smpp::{
    BindResp, CommandId, CommandStatus, Pdu, PduBody, PduHeader, SmppCodec, SubmitSmResp,
};
use smsg_store::{
    ConfigStore, EgressDisposition, EgressOutcome, IngressEnvelope, Ledger, MessageLog, MtPart,
    MtRouteRecord, PartitionKey, QuotaOp,
};
use std::collections::{HashMap, HashSet};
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
                                let id = format!("smsc-{seq:x}");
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

async fn setup_engine_with_cdr() -> (TempDir, Arc<GatewayEngine>, tokio::task::JoinHandle<()>) {
    let dir = TempDir::new().expect("tempdir");
    let cfg = EngineConfig {
        allow_private_webhooks: true,
        cdr: CdrConfig {
            enabled: true,
            store_enabled: true,
            log_body: true,
            retention_days: 30,
            ..Default::default()
        },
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

    let mut alice = User::new(
        Uid::new("u1").unwrap(),
        gid.clone(),
        "alice",
        PasswordHash::from_legacy_md5_plain("secret"),
    );
    alice.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
    alice.mt.quotas.submit_sm_count = Some(100);
    alice.mt.authorizations.http_bulk = true;
    engine.config_store.upsert_user(&alice).await.unwrap();

    let mut bob = User::new(
        Uid::new("u2").unwrap(),
        gid,
        "bob",
        PasswordHash::from_legacy_md5_plain("bobpass"),
    );
    bob.mt.quotas.balance = Some(Money::from_f64_rounded(5.0));
    bob.mt.quotas.submit_sm_count = Some(50);
    engine.config_store.upsert_user(&bob).await.unwrap();

    let (port, smsc_h) = spawn_mock_smsc().await;
    let cid = Cid::new("smsc1").unwrap();
    let mut conn = SmppClientConfig::new(cid.clone(), "127.0.0.1", port);
    conn.enabled = true;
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
    for _ in 0..50 {
        if engine.connectors.is_bound(&cid) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(engine.connectors.is_bound(&cid), "mock SMSC should bind");

    (dir, engine, smsc_h)
}

fn basic_auth(user: &str, pass: &str) -> String {
    format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{pass}")))
}

async fn body_str(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn assert_problem_json(
    resp: &axum::response::Response,
    expected_status: StatusCode,
    body: &str,
    expected_code: &str,
) -> Value {
    assert_eq!(resp.status(), expected_status, "body: {body}");
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json"),
        "expected RFC 9457 application/problem+json content-type"
    );
    let v: Value = serde_json::from_str(body).expect("problem JSON");
    assert_eq!(v["status"], expected_status.as_u16());
    assert_eq!(v["code"], expected_code);
    assert!(
        v["type"]
            .as_str()
            .is_some_and(|s| s.starts_with("https://smsg-rs.dev/errors/")),
        "unexpected problem type: {v}"
    );
    assert!(v["title"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(v["detail"].as_str().is_some_and(|s| !s.is_empty()));
    v
}

#[tokio::test]
async fn v2_api_key_lifecycle_scopes_revocation_and_legacy_bearer_rejection() {
    let (_dir, engine, smsc_h) = setup_engine_with_cdr().await;
    let admin_app = admin_router(engine.clone(), Some("admin-secret".into()), false);
    let rest_app = rest_router(engine.clone());

    // 1. Create a full-scope API key via POST /admin/api-keys -> 201 Created.
    let resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api-keys")
                .header(header::AUTHORIZATION, "Bearer admin-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "uid": "u1",
                        "name": "primary-key",
                        "scopes": ["messages:write", "messages:read", "balance:read", "rate:read"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: Value = serde_json::from_str(&body_str(resp).await).unwrap();
    let token = created["token"]
        .as_str()
        .expect("plaintext token")
        .to_owned();
    let key_id = created["key"]["key_id"]
        .as_str()
        .expect("key_id")
        .to_owned();
    assert!(token.starts_with("smsg_live_"), "unexpected token: {token}");
    assert!(
        created["key"].get("key_hash").is_none(),
        "key_hash must never be serialized"
    );

    // 2. List API keys via GET /admin/api-keys?uid=u1 -> redacted, no key_hash or token.
    let resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/api-keys?uid=u1")
                .header(header::AUTHORIZATION, "Bearer admin-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let listed: Value = serde_json::from_str(&body_str(resp).await).unwrap();
    let arr = listed.as_array().expect("api keys array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["key_id"], key_id);
    assert!(arr[0].get("key_hash").is_none());
    assert!(arr[0].get("token").is_none());

    let bearer = format!("Bearer {token}");

    // 3. Reject legacy `Bearer user:pass` and `Bearer base64(user:pass)` with 401 RFC 9457.
    for bogus in [
        "Bearer alice:secret".to_owned(),
        format!("Bearer {}", BASE64_STANDARD.encode("alice:secret")),
        "Bearer invalid-token".to_owned(),
    ] {
        let resp = rest_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v2/balance")
                    .header(header::AUTHORIZATION, &bogus)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
        let status = resp.status();
        let headers_copy = resp.headers().clone();
        let body = body_str(resp).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers_copy
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["code"], "UNAUTHORIZED");
    }

    // 4. GET /v2/balance with Bearer API key -> 200 OK { balance_micros, balance, sms_count }.
    let resp = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v2/balance")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bal: Value = serde_json::from_str(&body_str(resp).await).unwrap();
    assert_eq!(bal["balance_micros"], 10_000_000);
    assert_eq!(bal["balance"], 10.0);
    assert_eq!(bal["sms_count"], 100);

    // 5. POST /v2/rate with Bearer API key -> 200 OK { unit_rate_micros, unit_rate, parts }.
    let resp = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/rate")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "to": "628111222",
                        "from": "SMSG",
                        "content": "hello rate check"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rate: Value = serde_json::from_str(&body_str(resp).await).unwrap();
    assert_eq!(rate["unit_rate_micros"], 50_000);
    assert_eq!(rate["unit_rate"], 0.05);
    assert_eq!(rate["parts"], 1);

    // 6. POST /v2/messages with Bearer API key -> 202 Accepted.
    let resp = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "to": "628111222",
                        "from": "SMSG",
                        "content": "hello bearer v2",
                        "client_ref": "ref-001"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert!(!resp.headers().contains_key("idempotency-replayed"));
    let sent: Value = serde_json::from_str(&body_str(resp).await).unwrap();
    let msg_id = sent["id"].as_str().expect("msg id").to_owned();
    assert_eq!(sent["parts"], 1);
    assert_eq!(sent["unit_rate_micros"], 50_000);
    assert_eq!(sent["status"], "accepted");
    assert_eq!(sent["client_ref"], "ref-001");
    assert_eq!(sent["idempotency_replayed"], false);

    // 7. Wait for CDR flush & verify GET /v2/messages/{id} returns full status for owner.
    let mut found_status: Option<Value> = None;
    for _ in 0..100 {
        engine.cdr.flush().await;
        let resp = rest_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v2/messages/{msg_id}"))
                    .header(header::AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        if resp.status() == StatusCode::OK {
            found_status = Some(serde_json::from_str(&body_str(resp).await).unwrap());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let msg_status = found_status.expect("GET /v2/messages/{id} should return 200 after CDR flush");
    assert_eq!(msg_status["msg_id"], msg_id);
    assert_eq!(msg_status["dest_addr"], "628111222");
    assert_eq!(msg_status["client_ref"], "ref-001");
    assert_eq!(msg_status["unit_rate_micros"], 50_000);
    assert_eq!(msg_status["parts"], 1);

    // 8. Ownership isolation: Basic auth as bob cannot read alice's message -> 404 NOT_FOUND.
    let resp = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v2/messages/{msg_id}"))
                .header(header::AUTHORIZATION, basic_auth("bob", "bobpass"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = body_str(resp).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let prob: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(prob["code"], "NOT_FOUND");

    // 9. Basic auth as alice continues to work on GET /v2/messages/{id}, /v2/balance, /v2/rate.
    let alice_basic = basic_auth("alice", "secret");
    let resp = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v2/messages/{msg_id}"))
                .header(header::AUTHORIZATION, &alice_basic)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 10. Scope enforcement: write-only API key gets 403 FORBIDDEN on balance/rate/read.
    let resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api-keys")
                .header(header::AUTHORIZATION, "Bearer admin-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "uid": "u1",
                        "name": "write-only",
                        "scopes": ["messages:write"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let write_only: Value = serde_json::from_str(&body_str(resp).await).unwrap();
    let write_only_bearer = format!("Bearer {}", write_only["token"].as_str().unwrap());

    for (method, uri, body_opt) in [
        (Method::GET, "/v2/balance".to_owned(), None),
        (Method::GET, format!("/v2/messages/{msg_id}"), None),
        (
            Method::POST,
            "/v2/rate".to_owned(),
            Some(serde_json::json!({ "to": "628111", "content": "hi" }).to_string()),
        ),
    ] {
        let mut req = Request::builder()
            .method(method)
            .uri(&uri)
            .header(header::AUTHORIZATION, &write_only_bearer);
        if body_opt.is_some() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let resp = rest_app
            .clone()
            .oneshot(req.body(Body::from(body_opt.unwrap_or_default())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let text = body_str(resp).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "uri={uri} body={text}");
        assert_eq!(ct.as_deref(), Some("application/problem+json"));
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["code"], "FORBIDDEN");
    }

    // 11. Revoke primary API key via DELETE /admin/api-keys/{id} -> 200 OK, second delete -> 404.
    let resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/admin/api-keys/{key_id}"))
                .header(header::AUTHORIZATION, "Bearer admin-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rev: Value = serde_json::from_str(&body_str(resp).await).unwrap();
    assert_eq!(rev["revoked"], true);

    let resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/admin/api-keys/{key_id}"))
                .header(header::AUTHORIZATION, "Bearer admin-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 12. Revoked key is immediately rejected with 401 RFC 9457 Problem Details.
    let resp = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "after revoke" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let body = body_str(resp).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(ct.as_deref(), Some("application/problem+json"));
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "UNAUTHORIZED");

    // 13. Audit trail records api_key.create and api_key.revoke.
    let resp = admin_app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/audit")
                .header(header::AUTHORIZATION, "Bearer admin-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let audit_text = body_str(resp).await;
    assert!(audit_text.contains("api_key.create"));
    assert!(audit_text.contains("api_key.revoke"));

    engine.shutdown().await;
    smsc_h.abort();
}

#[tokio::test]
async fn v2_idempotency_single_charge_and_batch_dedup_and_problem_codes() {
    let (_dir, engine, smsc_h) = setup_engine_with_cdr().await;
    let rest_app = rest_router(engine.clone());
    let auth = basic_auth("alice", "secret");

    // First send with Idempotency-Key header.
    let r1 = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, &auth)
                .header("Idempotency-Key", "idem-order-42")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "dedup me" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::ACCEPTED);
    assert!(!r1.headers().contains_key("idempotency-replayed"));
    let v1: Value = serde_json::from_str(&body_str(r1).await).unwrap();
    assert_eq!(v1["idempotency_replayed"], false);
    let id1 = v1["id"].as_str().unwrap().to_owned();

    // Check balance after first send: 10.00 - 0.05 = 9.95 (9_950_000 micros).
    let bal1 = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v2/balance")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bal1_json: Value = serde_json::from_str(&body_str(bal1).await).unwrap();
    assert_eq!(bal1_json["balance_micros"], 9_950_000);
    assert_eq!(bal1_json["sms_count"], 99);

    // Retry with same Idempotency-Key -> replayed, same ID, Idempotency-Replayed: true, single charge!
    let r2 = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, &auth)
                .header("Idempotency-Key", "idem-order-42")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "dedup me" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::ACCEPTED);
    assert_eq!(
        r2.headers()
            .get("idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let v2: Value = serde_json::from_str(&body_str(r2).await).unwrap();
    assert_eq!(v2["id"], id1);
    assert_eq!(v2["idempotency_replayed"], true);
    assert_eq!(v2["unit_rate_micros"], 50_000);

    // Balance must still be 9_950_000 micros and sms_count 99 (no double charge!).
    let bal2 = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v2/balance")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bal2_json: Value = serde_json::from_str(&body_str(bal2).await).unwrap();
    assert_eq!(bal2_json["balance_micros"], 9_950_000);
    assert_eq!(bal2_json["sms_count"], 99);

    // Conflicting Idempotency-Key header vs JSON idempotency_key -> 400 INVALID_REQUEST.
    let conflict = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, &auth)
                .header("Idempotency-Key", "key-a")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "to": "628111",
                        "content": "conflict",
                        "idempotency_key": "key-b"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = conflict.status();
    let headers = conflict.headers().clone();
    let body = body_str(conflict).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let prob: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(prob["code"], "INVALID_REQUEST");

    // Batch with Idempotency-Key prefix + per-item failure carrying RFC 9457-style `code`.
    let batch_payload = serde_json::json!({
        "messages": [
            { "to": "628111", "content": "batch-1", "client_ref": "b1" },
            { "content": "missing to" }
        ]
    })
    .to_string();
    let b1 = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages:batch")
                .header(header::AUTHORIZATION, &auth)
                .header("Idempotency-Key", "batch-run-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(batch_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b1.status(), StatusCode::ACCEPTED);
    let b1_json: Value = serde_json::from_str(&body_str(b1).await).unwrap();
    assert_eq!(b1_json["accepted"], 1);
    assert_eq!(b1_json["failed"], 1);
    assert_eq!(b1_json["results"][0]["status"], "accepted");
    assert_eq!(b1_json["results"][0]["unit_rate_micros"], 50_000);
    assert_eq!(b1_json["results"][0]["idempotency_replayed"], false);
    assert_eq!(b1_json["results"][0]["client_ref"], "b1");
    assert_eq!(b1_json["results"][1]["status"], 400);
    assert_eq!(b1_json["results"][1]["code"], "INVALID_REQUEST");

    // Replay same batch -> item 0 replayed with identical id.
    let b2 = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages:batch")
                .header(header::AUTHORIZATION, &auth)
                .header("Idempotency-Key", "batch-run-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(batch_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b2.status(), StatusCode::ACCEPTED);
    let b2_json: Value = serde_json::from_str(&body_str(b2).await).unwrap();
    assert_eq!(b2_json["results"][0]["id"], b1_json["results"][0]["id"]);
    assert_eq!(b2_json["results"][0]["idempotency_replayed"], true);

    // Exhaust balance for bob in the live ledger -> 402 INSUFFICIENT_BALANCE RFC 9457.
    let uid_bob = Uid::new("u2").unwrap();
    engine
        .ledger
        .apply_quota_change(&uid_bob, QuotaOp::SetBalance(Some(Money::ZERO)))
        .await
        .unwrap();

    let resp = rest_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, basic_auth("bob", "bobpass"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "broke" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let body = body_str(resp).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(ct.as_deref(), Some("application/problem+json"));
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], 402);
    assert_eq!(v["code"], "INSUFFICIENT_BALANCE");
    assert!(v["smpp_status"].as_u64().is_some());

    // Set tiny http_throughput on alice and send 2 back-to-back -> 429 RATE_LIMITED RFC 9457.
    let uid_alice = Uid::new("u1").unwrap();
    engine
        .ledger
        .apply_quota_change(&uid_alice, QuotaOp::SetHttpThroughput(Some(1.0)))
        .await
        .unwrap();
    let mut got_429 = false;
    for i in 0..5 {
        let resp = rest_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/messages")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "to": "628111", "content": format!("rl-{i}") })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            let ct = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let body = body_str(resp).await;
            assert_eq!(ct.as_deref(), Some("application/problem+json"));
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["code"], "RATE_LIMITED");
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "expected 429 RATE_LIMITED RFC 9457 problem");
    engine
        .ledger
        .apply_quota_change(&uid_alice, QuotaOp::SetHttpThroughput(None))
        .await
        .unwrap();

    // Remove MT route 0 -> 422 NO_ROUTE RFC 9457.
    engine.config_store.delete_mt_route(0).await.unwrap();
    engine.reload_snapshot().await.unwrap();
    let resp = rest_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v2/messages")
                .header(header::AUTHORIZATION, &auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "to": "628111", "content": "no route" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body = body_str(resp).await;
    let fake_resp = axum::response::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/problem+json")
        .body(Body::empty())
        .unwrap();
    assert_problem_json(
        &fake_resp,
        StatusCode::UNPROCESSABLE_ENTITY,
        &body,
        "NO_ROUTE",
    );

    engine.shutdown().await;
    smsc_h.abort();
}

#[tokio::test]
async fn openapi_endpoints_and_metrics_histograms_and_dlq_counters() {
    let (_dir, engine, smsc_h) = setup_engine_with_cdr().await;
    let rest_app = rest_router(engine.clone());
    let admin_app = admin_router(engine.clone(), Some("admin-tok".into()), false);
    let legacy_app = legacy_router(engine.clone());

    // 1. Both GET /openapi.json and GET /v2/openapi.json serve identical valid OpenAPI 3.1.0.
    for path in ["/openapi.json", "/v2/openapi.json"] {
        let resp = rest_app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let text = body_str(resp).await;
        assert_eq!(text, openapi::openapi_spec_json());
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["openapi"], "3.1.0");
    }

    // 2. Drive real HTTP submit + idempotency hit so histogram & counter values are non-zero.
    let auth = basic_auth("alice", "secret");
    for _ in 0..2 {
        let resp = rest_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/messages")
                    .header(header::AUTHORIZATION, &auth)
                    .header("Idempotency-Key", "metrics-idem-1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "to": "628111", "content": "metric ping" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
    }

    // 3. Seed 2 DLQ entries on an unbound CID and exercise GET /admin/dlq, POST /admin/dlq/{id}/replay,
    // DELETE /admin/dlq so `smsg_dlq_replayed_total` and `smsg_dlq_purged_total` increment via engine!
    let dlq_cid = Cid::new("dlq-smsc").unwrap();
    let pkey = PartitionKey::new(dlq_cid.clone(), 0);
    for i in 0..2 {
        let parent = Uuid::now_v7();
        let part = MtPart {
            parent_msg_id: parent,
            part_no: 1,
            total_parts: 1,
            cid: dlq_cid.clone(),
            priority: 0,
            source_addr: CompactString::new("SMSG"),
            destination_addr: CompactString::new(format!("628999{i}")),
            short_message: bytes::Bytes::from_static(b"dlq-test"),
            data_coding: 0,
            esm_class: 0,
            registered_delivery: 0,
            validity_period: None,
            schedule_delivery_time: None,
            protocol_id: 0,
            replace_if_present_flag: 0,
            sm_default_msg_id: 0,
            service_type: CompactString::default(),
            source_addr_ton: 0,
            source_addr_npi: 0,
            dest_addr_ton: 1,
            dest_addr_npi: 1,
            custom_tlvs: Default::default(),
            sar_ref: None,
            created_at: chrono::Utc::now(),
            expires_at: None,
            traceparent: None,
            client_ref: None,
            uid: Some(CompactString::new("u1")),
            gid: Some(CompactString::new("g1")),
            source_connector: Some(CompactString::new("v2")),
            unit_rate_micros: 50_000,
            total_charge_micros: 50_000,
            tags: Default::default(),
        };
        engine
            .message_log
            .append_ingress(IngressEnvelope {
                parent_msg_id: parent,
                parts: [part].into_iter().collect(),
                charge: None,
                dlr_origin: None,
            })
            .await
            .unwrap();
    }
    let leased = engine
        .message_log
        .lease(&pkey, 10, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(leased.len(), 2);
    for item in leased {
        engine
            .message_log
            .settle_egress(EgressDisposition {
                record_id: item.record_id,
                parent_msg_id: item.part.parent_msg_id,
                part_no: item.part.part_no,
                outcome: EgressOutcome::DeadLetter {
                    reason: CompactString::new("ESME_RINVDSTADR"),
                },
                settle_late_bill: None,
                lease_generation: 0,
            })
            .await
            .unwrap();
    }

    let list_resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/dlq")
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let dlq_items: Value = serde_json::from_str(&body_str(list_resp).await).unwrap();
    let dlq_arr = dlq_items.as_array().expect("dlq array");
    assert_eq!(dlq_arr.len(), 2);
    let first_dlq_id = dlq_arr[0]["id"].as_str().unwrap().to_owned();

    // Replay first DLQ entry.
    let replay_resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/dlq/{first_dlq_id}/replay"))
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);

    // Purge remaining DLQ entry.
    let purge_resp = admin_app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/admin/dlq")
                .header(header::AUTHORIZATION, "Bearer admin-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(purge_resp.status(), StatusCode::OK);

    // 4. Scrape GET /metrics and validate every histogram & new operational counter/gauge.
    let metrics_resp = legacy_app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = body_str(metrics_resp).await;

    let mut seen_help = HashSet::new();
    let mut seen_type: HashMap<String, String> = HashMap::new();
    let mut pending_help: Option<String> = None;

    for (idx, raw) in metrics_text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let name = rest.split_whitespace().next().unwrap();
            assert!(pending_help.is_none(), "line {}: consecutive HELP", idx + 1);
            assert!(seen_help.insert(name.to_owned()), "duplicate HELP {name}");
            pending_help = Some(name.to_owned());
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut it = rest.split_whitespace();
            let name = it.next().unwrap();
            let kind = it.next().unwrap();
            assert_eq!(
                pending_help.take().as_deref(),
                Some(name),
                "line {}: # TYPE {name} must follow # HELP {name}",
                idx + 1
            );
            seen_type.insert(name.to_owned(), kind.to_owned());
        }
    }
    assert!(pending_help.is_none());

    for hist in [
        "smsg_http_submit_duration_seconds",
        "smsg_grpc_submit_duration_seconds",
        "smsg_smpp_submit_duration_seconds",
        "smsg_wal_fsync_duration_seconds",
        "smsg_dlr_turnaround_duration_seconds",
        "smsg_webhook_rtt_duration_seconds",
    ] {
        assert_eq!(
            seen_type.get(hist).map(String::as_str),
            Some("histogram"),
            "missing histogram TYPE for {hist}"
        );
        assert!(metrics_text.contains(&format!("{hist}_bucket{{le=\"+Inf\"}}")));
        assert!(metrics_text.contains(&format!("{hist}_sum ")));
        assert!(metrics_text.contains(&format!("{hist}_count ")));
    }

    for (name, expected_kind) in [
        ("smsg_grpc_requests_total", "counter"),
        ("smsg_grpc_errors_total", "counter"),
        ("smsg_grpc_active_streams", "gauge"),
        ("smsg_dlq_enqueued_total", "counter"),
        ("smsg_dlq_replayed_total", "counter"),
        ("smsg_dlq_purged_total", "counter"),
        ("smsg_dlr_matched_total", "counter"),
        ("smsg_dlr_early_total", "counter"),
        ("smsg_dlr_miss_total", "counter"),
        ("smsg_dlr_expired_total", "counter"),
        ("smsg_webhook_success_total", "counter"),
        ("smsg_webhook_retry_total", "counter"),
        ("smsg_webhook_4xx_total", "counter"),
        ("smsg_webhook_5xx_total", "counter"),
        ("smsg_webhook_ssrf_blocked_total", "counter"),
        ("smsg_cdr_dropped_total", "counter"),
        ("smsg_ha_self_fence_total", "counter"),
        ("smsg_ha_lease_acquired_total", "counter"),
        ("smsg_ha_lease_released_total", "counter"),
        ("smsg_auth_cache_hits_total", "counter"),
        ("smsg_auth_cache_misses_total", "counter"),
        ("smsg_auth_ip_lockouts_total", "counter"),
        ("smsg_idempotency_hits_total", "counter"),
    ] {
        assert_eq!(
            seen_type.get(name).map(String::as_str),
            Some(expected_kind),
            "metric {name} should have TYPE {expected_kind}"
        );
    }

    // Verify real non-zero values recorded during this test!
    assert!(
        metrics_text.contains("smsg_http_submit_duration_seconds_count 2"),
        "expected 2 HTTP submit latency observations:\n{metrics_text}"
    );
    assert!(metrics_text.contains("smsg_idempotency_hits_total 1"));
    assert!(metrics_text.contains("smsg_dlq_replayed_total 1"));
    assert!(metrics_text.contains("smsg_dlq_purged_total 1"));

    engine.shutdown().await;
    smsc_h.abort();
}
