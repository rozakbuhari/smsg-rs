mod common;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use chrono::Utc;
use compact_str::CompactString;
use smsg_core::{GatewayError, HttpMethod, Money};
use smsg_engine::{
    API_KEY_PREFIX, AtomicHistogram, CdrConfig, CdrEventKind, EngineConfig, InterceptorResponse,
    MtSource, MtSubmitRequest, RPC_LATENCY_BUCKETS, is_api_key_token,
};
use smsg_router::{InterceptorRule, MtRoute, MtRouteKind};
use smsg_smpp::CommandStatus;
use smsg_store::{ConfigStore, InterceptorDirection, Ledger, QuotaOp};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
async fn idempotency_dedup_no_double_billing_isolation_and_failed_not_cached() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let alice_uid =
        common::upsert_group_and_user(&engine, "g1", "u_alice", "alice", "pass1", |u| {
            u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
            u.mt.quotas.submit_sm_count = Some(50);
        })
        .await
        .uid;
    let bob_uid = common::upsert_group_and_user(&engine, "g1", "u_bob", "bob", "pass2", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
        u.mt.quotas.submit_sm_count = Some(50);
    })
    .await
    .uid;
    let broke_uid =
        common::upsert_group_and_user(&engine, "g1", "u_broke", "broke", "pass3", |u| {
            u.mt.quotas.balance = Some(Money::ZERO);
            u.mt.quotas.submit_sm_count = Some(10);
        })
        .await
        .uid;

    let cid = common::upsert_smpp_connector(&engine, "smsc1", smsc.local_addr, |c| {
        c.enabled = true;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(0.05),
        },
    )
    .await;
    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    // 1. Validation rejects empty, blank, >128 char, control char, and non-ASCII keys.
    for bad_key in [
        "".to_owned(),
        "   ".to_owned(),
        "x".repeat(129),
        "bad\x07key".to_owned(),
        "café-key".to_owned(),
    ] {
        let err = engine
            .submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::new("alice"),
                    password: Some(CompactString::new("pass1")),
                    destination_addr: CompactString::new("628111111111"),
                    content: Some("hello".to_owned()),
                    idempotency_key: Some(CompactString::new(&bad_key)),
                    ..Default::default()
                },
            )
            .await
            .expect_err("invalid idempotency_key must be rejected");
        assert!(
            matches!(err, GatewayError::Validation(_)),
            "expected Validation error for key {bad_key:?}, got {err:?}"
        );
    }

    // 2. First submit with valid key succeeds, bills once, and is NOT marked replayed.
    let first = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("alice"),
                password: Some(CompactString::new("pass1")),
                destination_addr: CompactString::new("628111111111"),
                content: Some("Order confirmed".to_owned()),
                idempotency_key: Some(CompactString::new("order-123")),
                ..Default::default()
            },
        )
        .await
        .expect("first submit");
    assert!(!first.idempotency_replayed);
    assert_eq!(first.unit_rate, Money::from_f64_rounded(0.05));
    assert_eq!(first.unit_rate_micros, 50_000);
    assert_eq!(
        engine
            .telemetry
            .idempotency_hits_total
            .load(Ordering::Relaxed),
        0
    );

    // 3. Exact retry by alice hits cache -> identical msg_id, replayed=true, NO double billing.
    let replay = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("alice"),
                password: Some(CompactString::new("pass1")),
                destination_addr: CompactString::new("628111111111"),
                content: Some("Order confirmed".to_owned()),
                idempotency_key: Some(CompactString::new("order-123")),
                ..Default::default()
            },
        )
        .await
        .expect("replayed submit");
    assert!(replay.idempotency_replayed);
    assert_eq!(replay.msg_id, first.msg_id);
    assert_eq!(replay.parts, first.parts);
    assert_eq!(replay.unit_rate, first.unit_rate);
    assert_eq!(replay.unit_rate_micros, first.unit_rate_micros);
    assert_eq!(replay.traceparent, first.traceparent);
    assert_eq!(
        engine
            .telemetry
            .idempotency_hits_total
            .load(Ordering::Relaxed),
        1
    );

    let alice_bal = engine
        .get_balance_for_uid(&alice_uid)
        .await
        .expect("alice balance");
    assert_eq!(
        alice_bal.balance,
        Some(Money::from_f64_rounded(9.95)),
        "replayed submit must not double-charge balance"
    );
    assert_eq!(
        alice_bal.sms_count,
        Some(49),
        "replayed submit must not double-decrement sms_count"
    );

    // 4. Different user (bob) using the SAME idempotency key is completely isolated.
    let bob_res = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("bob"),
                password: Some(CompactString::new("pass2")),
                destination_addr: CompactString::new("628222222222"),
                content: Some("Bob order".to_owned()),
                idempotency_key: Some(CompactString::new("order-123")),
                ..Default::default()
            },
        )
        .await
        .expect("bob submit with same key");
    assert!(!bob_res.idempotency_replayed);
    assert_ne!(bob_res.msg_id, first.msg_id);
    let bob_bal = engine
        .get_balance_for_uid(&bob_uid)
        .await
        .expect("bob balance");
    assert_eq!(bob_bal.balance, Some(Money::from_f64_rounded(9.95)));

    // Wait for upstream SMSC to receive both distinct submits and verify NO duplicate arrived.
    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() >= 2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        smsc.captured_pdus().len(),
        2,
        "replayed submission must never enqueue a duplicate SMS"
    );

    // 5. Failed request (insufficient balance) is NOT cached; subsequent retry after top-up succeeds.
    let fail_err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("broke"),
                password: Some(CompactString::new("pass3")),
                destination_addr: CompactString::new("628333333333"),
                content: Some("Need credit".to_owned()),
                idempotency_key: Some(CompactString::new("retry-after-topup")),
                ..Default::default()
            },
        )
        .await
        .expect_err("zero balance must fail");
    assert!(matches!(fail_err, GatewayError::Charging(_)));

    engine
        .ledger
        .apply_quota_change(
            &broke_uid,
            QuotaOp::SetBalance(Some(Money::from_f64_rounded(1.0))),
        )
        .await
        .expect("top up balance");

    let recovered = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("broke"),
                password: Some(CompactString::new("pass3")),
                destination_addr: CompactString::new("628333333333"),
                content: Some("Need credit".to_owned()),
                idempotency_key: Some(CompactString::new("retry-after-topup")),
                ..Default::default()
            },
        )
        .await
        .expect("retry after top-up must succeed");
    assert!(!recovered.idempotency_replayed);

    engine.shutdown().await;
}

#[tokio::test]
async fn idempotency_concurrent_in_flight_coalescing() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;

    // Spin up a slow MT interceptor (150 ms) so 8 concurrent requests genuinely overlap in-flight.
    let interceptor_hits = Arc::new(AtomicUsize::new(0));
    let hits_state = Arc::clone(&interceptor_hits);
    let app = Router::new()
        .route(
            "/intercept",
            post(move |State(counter): State<Arc<AtomicUsize>>| async move {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(150)).await;
                let resp = InterceptorResponse {
                    action: Some("allow".to_owned()),
                    ..Default::default()
                };
                (StatusCode::OK, serde_json::to_string(&resp).unwrap())
            }),
        )
        .with_state(hits_state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind interceptor");
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let uid = common::upsert_group_and_user(&engine, "g1", "u_conc", "conc", "secret", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
        u.mt.quotas.submit_sm_count = Some(100);
    })
    .await
    .uid;

    let cid = common::upsert_smpp_connector(&engine, "smsc1", smsc.local_addr, |c| {
        c.enabled = true;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(0.10),
        },
    )
    .await;
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 0,
            filters: vec![],
            url: format!("http://{addr}/intercept"),
            timeout_ms: 5_000,
            fail_open: false,
        },
    )
    .await;
    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    // Launch 8 identical concurrent submissions simultaneously.
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let eng = Arc::clone(&engine);
        handles.push(tokio::spawn(async move {
            eng.submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::new("conc"),
                    password: Some(CompactString::new("secret")),
                    destination_addr: CompactString::new("628999999999"),
                    content: Some("Single flight test".to_owned()),
                    idempotency_key: Some(CompactString::new("concurrent-flight-1")),
                    ..Default::default()
                },
            )
            .await
            .expect("concurrent submit")
        }));
    }

    let mut results = Vec::with_capacity(8);
    for h in handles {
        results.push(h.await.expect("join"));
    }

    let expected_msg_id = results[0].msg_id;
    let leaders = results.iter().filter(|r| !r.idempotency_replayed).count();
    let replayed = results.iter().filter(|r| r.idempotency_replayed).count();
    assert_eq!(leaders, 1, "exactly one caller must execute the submission");
    assert_eq!(
        replayed, 7,
        "the other 7 concurrent callers must be replayed"
    );
    for r in &results {
        assert_eq!(r.msg_id, expected_msg_id);
        assert_eq!(r.unit_rate_micros, 100_000);
    }
    assert_eq!(
        interceptor_hits.load(Ordering::SeqCst),
        1,
        "single-flight coalescing must execute interceptor exactly once"
    );
    assert_eq!(
        engine
            .telemetry
            .idempotency_hits_total
            .load(Ordering::Relaxed),
        7
    );

    let bal = engine.get_balance_for_uid(&uid).await.expect("balance");
    assert_eq!(
        bal.balance,
        Some(Money::from_f64_rounded(9.90)),
        "concurrent identical retries must bill exactly once"
    );
    assert_eq!(bal.sms_count, Some(99));

    common::wait_until(Duration::from_secs(5), || !smsc.captured_pdus().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        smsc.captured_pdus().len(),
        1,
        "only one SMS PDU must be transmitted to upstream SMSC"
    );

    engine.shutdown().await;
    server.abort();
}

#[tokio::test]
async fn api_key_lifecycle_auth_scopes_revocation_expiry_and_submit_integration() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let uid = common::upsert_group_and_user(&engine, "g1", "u_api", "apiuser", "pw", |u| {
        u.mt.authorizations.http_bulk = true;
        u.mt.quotas.balance = Some(Money::from_f64_rounded(5.0));
        u.mt.quotas.submit_sm_count = Some(25);
        u.smpps.ip_allowlist = vec!["10.0.0.0/8".parse().unwrap()];
    })
    .await
    .uid;

    let cid = common::upsert_smpp_connector(&engine, "smsc1", smsc.local_addr, |c| {
        c.enabled = true;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(0.02),
        },
    )
    .await;
    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    // 1. Create scoped API key & verify format + hash isolation.
    let (record, full_key) = engine
        .create_api_key(
            &uid,
            "prod-sender".to_owned(),
            vec![
                "messages:write".to_owned(),
                "messages:read".to_owned(),
                "balance:read".to_owned(),
                "rate:read".to_owned(),
            ],
            Some(Utc::now().timestamp() + 3600),
        )
        .await
        .expect("create_api_key");

    // Whitespace-only scope entries must be rejected (never silently stripped into wildcard `[]`).
    let blank_scope_err = engine
        .create_api_key(&uid, "bad-scope".to_owned(), vec!["   ".to_owned()], None)
        .await
        .expect_err("whitespace-only scope must fail");
    assert!(matches!(blank_scope_err, GatewayError::Validation(_)));

    assert!(is_api_key_token(&full_key));
    assert!(full_key.starts_with(API_KEY_PREFIX));
    assert_eq!(record.key_prefix.len(), API_KEY_PREFIX.len() + 12);
    assert_eq!(full_key.len(), API_KEY_PREFIX.len() + 12 + 1 + 48);
    assert_eq!(record.key_hash.len(), 64);
    assert_ne!(record.key_hash, full_key);

    let listed = engine
        .list_api_keys(Some(&uid))
        .await
        .expect("list_api_keys");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key_id, record.key_id);

    // 2. Authenticate valid key with allowed IP & matching scope.
    let allowed_ip: IpAddr = "10.1.2.3".parse().unwrap();
    let authed_user = engine
        .authenticate_api_key(&full_key, Some("messages:write"), Some(allowed_ip))
        .await
        .expect("valid api key");
    assert_eq!(authed_user.uid, uid);

    // Wait briefly for debounced background last_used_at update to persist.
    let mut touched = false;
    for _ in 0..40 {
        if engine
            .config_store
            .get_api_key_by_prefix(&record.key_prefix)
            .await
            .ok()
            .flatten()
            .and_then(|r| r.last_used_at)
            .is_some()
        {
            touched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(touched, "last_used_at should be updated asynchronously");

    // 3. Disallowed IP is rejected by user's ip_allowlist.
    let denied_ip: IpAddr = "192.168.1.9".parse().unwrap();
    let ip_err = engine
        .authenticate_api_key(&full_key, Some("messages:write"), Some(denied_ip))
        .await
        .expect_err("IP outside allowlist must fail");
    assert!(matches!(ip_err, GatewayError::Authorization(_)));

    // 4. Missing required scope is rejected with Authorization error.
    let scope_err = engine
        .authenticate_api_key(&full_key, Some("admin:write"), Some(allowed_ip))
        .await
        .expect_err("missing scope must fail");
    assert!(matches!(scope_err, GatewayError::Authorization(_)));

    // 5. Wrong secret (mutated final hex nibble) is rejected with Authentication error.
    let mut bad_secret = full_key.clone();
    let last_ch = bad_secret.pop().unwrap();
    bad_secret.push(if last_ch == '0' { '1' } else { '0' });
    let bad_err = engine
        .authenticate_api_key(&bad_secret, None, Some(allowed_ip))
        .await
        .expect_err("tampered secret must fail");
    assert!(matches!(bad_err, GatewayError::Authentication(_)));

    // 6. Seamless submit_mt, check_rate, get_balance_with_api_key, authorize_http_bulk_with_api_key.
    let sub = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                api_key: Some(CompactString::new(&full_key)),
                peer_ip: Some(allowed_ip),
                destination_addr: CompactString::new("628123456789"),
                content: Some("Sent via API key".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt with api_key");
    assert_eq!(sub.unit_rate_micros, 20_000);

    let rate = engine
        .check_rate(MtSubmitRequest {
            api_key: Some(CompactString::new(&full_key)),
            peer_ip: Some(allowed_ip),
            destination_addr: CompactString::new("628123456789"),
            content: Some("Rate via API key".to_owned()),
            ..Default::default()
        })
        .await
        .expect("check_rate with api_key");
    assert_eq!(rate.unit_rate, Money::from_f64_rounded(0.02));

    let bal = engine
        .get_balance_with_api_key(&full_key, Some(allowed_ip))
        .await
        .expect("get_balance_with_api_key");
    assert_eq!(bal.balance, Some(Money::from_f64_rounded(4.98)));

    let bulk_uid = engine
        .authorize_http_bulk_with_api_key(&full_key, Some(allowed_ip))
        .await
        .expect("authorize_http_bulk_with_api_key");
    assert_eq!(bulk_uid, uid);

    // 7. Read-only key cannot submit_mt (requires "messages:write"), check_rate ("rate:read"), or get_balance ("balance:read").
    let (_ro_rec, ro_key) = engine
        .create_api_key(
            &uid,
            "read-only".to_owned(),
            vec!["messages:read".to_owned()],
            None,
        )
        .await
        .expect("create read-only key");
    let ro_rate_err = engine
        .check_rate(MtSubmitRequest {
            api_key: Some(CompactString::new(&ro_key)),
            peer_ip: Some(allowed_ip),
            destination_addr: CompactString::new("628123456789"),
            content: Some("Rate via read-only key".to_owned()),
            ..Default::default()
        })
        .await
        .expect_err("check_rate must require rate:read scope");
    assert!(matches!(ro_rate_err, GatewayError::Authorization(_)));
    let ro_bal_err = engine
        .get_balance_with_api_key(&ro_key, Some(allowed_ip))
        .await
        .expect_err("get_balance_with_api_key must require balance:read scope");
    assert!(matches!(ro_bal_err, GatewayError::Authorization(_)));

    // 7b. Basic Auth also enforces user's ip_allowlist.
    let basic_ip_err = engine
        .get_balance("apiuser", "pw", Some(denied_ip))
        .await
        .expect_err("Basic Auth from disallowed IP must fail");
    assert!(matches!(basic_ip_err, GatewayError::Authorization(_)));
    let basic_ok = engine
        .get_balance("apiuser", "pw", Some(allowed_ip))
        .await
        .expect("Basic Auth from allowed IP must succeed");
    assert_eq!(basic_ok.balance, Some(Money::from_f64_rounded(4.98)));
    let ro_err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                api_key: Some(CompactString::new(&ro_key)),
                peer_ip: Some(allowed_ip),
                destination_addr: CompactString::new("628123456789"),
                content: Some("Should fail".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect_err("read-only key must not submit_mt");
    assert!(matches!(ro_err, GatewayError::Authorization(_)));

    // 8. Expired key is rejected immediately.
    let (_exp_rec, exp_key) = engine
        .create_api_key(
            &uid,
            "already-expired".to_owned(),
            vec![],
            Some(Utc::now().timestamp() - 60),
        )
        .await
        .expect("create expired key");
    let exp_err = engine
        .authenticate_api_key(&exp_key, None, Some(allowed_ip))
        .await
        .expect_err("expired key must fail");
    assert!(matches!(exp_err, GatewayError::Authentication(_)));

    // 9. Revocation takes effect immediately (0ms lag).
    assert!(
        engine
            .revoke_api_key(&record.key_id)
            .await
            .expect("revoke_api_key")
    );
    assert!(
        !engine
            .revoke_api_key(&record.key_id)
            .await
            .expect("second revoke returns false")
    );
    let rev_err = engine
        .authenticate_api_key(&full_key, None, Some(allowed_ip))
        .await
        .expect_err("revoked key must fail");
    assert!(matches!(rev_err, GatewayError::Authentication(_)));

    engine.shutdown().await;
}

#[tokio::test]
async fn get_message_status_owner_isolation_dlr_enrichment_and_unknown() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    smsc.set_duplicate_dlr_count(1);

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        cdr: CdrConfig {
            enabled: true,
            store_enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let alice_uid = common::upsert_group_and_user(&engine, "g1", "u_alice", "alice", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
    })
    .await
    .uid;
    let bob_uid = common::upsert_group_and_user(&engine, "g1", "u_bob", "bob", "pw", |_| {})
        .await
        .uid;

    let cid = common::upsert_smpp_connector(&engine, "smsc1", smsc.local_addr, |c| {
        c.enabled = true;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(0.05),
        },
    )
    .await;
    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    let sub = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("alice"),
                password: Some(CompactString::new("pw")),
                source_addr: Some(CompactString::new("ACME")),
                destination_addr: CompactString::new("628123456789"),
                content: Some("Status test".to_owned()),
                dlr: Some(true),
                dlr_url: Some("http://127.0.0.1:1/dlr".to_owned()),
                dlr_level: Some(3),
                dlr_method: Some(HttpMethod::Post),
                client_ref: Some(CompactString::new("ref-status-1")),
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt");

    common::wait_until(Duration::from_secs(5), || {
        engine
            .cdr
            .recent(20)
            .iter()
            .any(|e| e.msg_id == sub.msg_id && e.kind == CdrEventKind::DlrUpdated)
    })
    .await;
    engine.cdr.flush().await;

    let msg_id_str = sub.msg_id.to_string();

    // 1. Owner gets full enriched status record.
    let status = engine
        .get_message_status(Some(&alice_uid), &msg_id_str)
        .await
        .expect("get_message_status")
        .expect("status present for owner");
    assert_eq!(status.msg_id, sub.msg_id);
    assert_eq!(status.client_ref.as_deref(), Some("ref-status-1"));
    assert_eq!(status.uid.as_deref(), Some("u_alice"));
    assert_eq!(status.source_addr, "ACME");
    assert_eq!(status.dest_addr, "628123456789");
    assert_eq!(status.parts, 1);
    assert_eq!(status.status, "DELIVRD");
    assert_eq!(status.smpp_status.as_deref(), Some("0x00000000"));
    assert_eq!(status.connector_id.as_deref(), Some("smsc1"));
    assert!(status.smsc_msg_id.is_some());
    assert_eq!(status.unit_rate_micros, 50_000);
    assert_eq!(status.total_charge_micros, 50_000);
    assert_eq!(status.dlr_status.as_deref(), Some("DELIVRD"));
    assert_eq!(status.dlr_err.as_deref(), Some("000"));
    assert!(status.dlr_received_at.is_some());

    // Confirm clean JSON serialization.
    let json = serde_json::to_value(&status).expect("serialize MessageStatusInfo");
    assert_eq!(json["status"], "DELIVRD");
    assert_eq!(json["unit_rate_micros"], 50_000);

    // 2. Admin (uid = None) can also read the record.
    let admin_view = engine
        .get_message_status(None, &msg_id_str)
        .await
        .expect("admin lookup");
    assert_eq!(admin_view.as_ref().map(|s| s.msg_id), Some(sub.msg_id));

    // 3. Another user (bob) gets None (strict tenant/user isolation).
    let other_view = engine
        .get_message_status(Some(&bob_uid), &msg_id_str)
        .await
        .expect("other user lookup");
    assert!(other_view.is_none());

    // 4. Unknown UUID and malformed ID both return None.
    assert!(
        engine
            .get_message_status(Some(&alice_uid), &Uuid::now_v7().to_string())
            .await
            .expect("unknown uuid")
            .is_none()
    );
    assert!(
        engine
            .get_message_status(Some(&alice_uid), "not-a-valid-uuid")
            .await
            .expect("malformed uuid")
            .is_none()
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn atomic_histogram_and_operational_telemetry_on_real_flows() {
    // ── Part A: AtomicHistogram bucket math, +Inf, sum, count, Prometheus render ──
    let hist = AtomicHistogram::new(RPC_LATENCY_BUCKETS);
    hist.observe(Duration::from_micros(500)); // == 0.0005 -> bucket 0
    hist.observe(Duration::from_millis(1)); // == 0.001 -> bucket 1
    hist.observe(Duration::from_millis(2)); // <= 0.0025 -> bucket 2
    hist.observe(Duration::from_secs(10)); // == 10.0 -> last finite bucket
    hist.observe(Duration::from_secs(25)); // > 10.0 -> +Inf overflow only

    let snap = hist.snapshot();
    assert_eq!(snap.count, 5);
    assert!((snap.sum_secs - 35.0035).abs() < 1e-6);
    assert_eq!(snap.buckets.len(), RPC_LATENCY_BUCKETS.len());
    assert_eq!(snap.buckets[0], (0.0005, 1));
    assert_eq!(snap.buckets[1], (0.001, 2));
    assert_eq!(snap.buckets[2], (0.0025, 3));
    assert_eq!(*snap.buckets.last().unwrap(), (10.0, 4));
    // Verify monotonic non-decreasing invariant.
    for w in snap.buckets.windows(2) {
        assert!(w[0].1 <= w[1].1);
    }
    let mut rendered = String::new();
    snap.render_prometheus(&mut rendered, "smsg_test_latency_seconds", "Test latency");
    assert!(rendered.contains("# HELP smsg_test_latency_seconds Test latency"));
    assert!(rendered.contains("# TYPE smsg_test_latency_seconds histogram"));
    assert!(rendered.contains("smsg_test_latency_seconds_bucket{le=\"0.0005\"} 1"));
    assert!(rendered.contains("smsg_test_latency_seconds_bucket{le=\"+Inf\"} 5"));
    assert!(rendered.contains("smsg_test_latency_seconds_count 5"));

    // ── Part B: Live operational telemetry counters & histograms on real engine flows ──
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    smsc.set_duplicate_dlr_count(1);

    // Local DLR webhook server: returns 500 on first attempt, then 200 ACK/Jasmin on retry.
    let wh_attempts = Arc::new(AtomicUsize::new(0));
    let wh_state = Arc::clone(&wh_attempts);
    let wh_app = Router::new()
        .route(
            "/dlr",
            post(move |State(counter): State<Arc<AtomicUsize>>| async move {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    (StatusCode::INTERNAL_SERVER_ERROR, "temp failure")
                } else {
                    (StatusCode::OK, "ACK/Jasmin")
                }
            }),
        )
        .with_state(wh_state);
    let wh_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook");
    let wh_addr = wh_listener.local_addr().unwrap();
    let wh_server = tokio::spawn(async move {
        let _ = axum::serve(wh_listener, wh_app).await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        dlr_max_retries: 2,
        dlr_retry_delay_secs: 0,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    common::upsert_group_and_user(&engine, "g1", "u_tel", "teluser", "secret", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
    })
    .await;

    let cid = common::upsert_smpp_connector(&engine, "smsc1", smsc.local_addr, |c| {
        c.enabled = true;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(0.01),
        },
    )
    .await;
    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    // 1. First submit -> auth cache miss; second submit -> auth cache hit.
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("teluser"),
                password: Some(CompactString::new("secret")),
                destination_addr: CompactString::new("628123456789"),
                content: Some("Telemetry 1".to_owned()),
                dlr: Some(true),
                dlr_url: Some(format!("http://{wh_addr}/dlr")),
                dlr_level: Some(2), // Terminal only -> hits webhook server
                dlr_method: Some(HttpMethod::Post),
                ..Default::default()
            },
        )
        .await
        .expect("submit 1");

    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("teluser"),
                password: Some(CompactString::new("secret")),
                destination_addr: CompactString::new("628123456789"),
                content: Some("Telemetry 2".to_owned()),
                source_connector: Some(CompactString::new("grpc")),
                ..Default::default()
            },
        )
        .await
        .expect("submit 2");

    assert_eq!(
        engine
            .telemetry
            .auth_cache_misses_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine
            .telemetry
            .auth_cache_hits_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(engine.telemetry.http_submit_latency.snapshot().count, 1);
    assert_eq!(engine.telemetry.grpc_submit_latency.snapshot().count, 1);
    assert_eq!(engine.telemetry.wal_fsync_latency.snapshot().count, 2);

    // Wait for DLR correlation + webhook retry & success.
    common::wait_until(Duration::from_secs(5), || {
        engine
            .telemetry
            .webhook_success_total
            .load(Ordering::Relaxed)
            >= 1
    })
    .await;
    assert_eq!(
        engine.telemetry.dlr_matched_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(engine.telemetry.dlr_turnaround_latency.snapshot().count, 1);
    assert_eq!(
        engine.telemetry.webhook_5xx_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine.telemetry.webhook_retry_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine
            .telemetry
            .webhook_success_total
            .load(Ordering::Relaxed),
        1
    );
    assert!(engine.telemetry.webhook_rtt_latency.snapshot().count >= 2);

    // 2. Permanent SMSC failure -> dlq_enqueued_total, then replay_dlq & purge_dlq counters.
    smsc.set_status(CommandStatus::EsmeRinvdstadr);
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("teluser"),
                password: Some(CompactString::new("secret")),
                destination_addr: CompactString::new("628000000001"),
                content: Some("Will DLQ".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("submit for dlq");

    common::wait_until(Duration::from_secs(5), || {
        engine.telemetry.dlq_enqueued_total.load(Ordering::Relaxed) >= 1
    })
    .await;
    assert_eq!(
        engine.telemetry.dlq_enqueued_total.load(Ordering::Relaxed),
        1
    );

    let dlq_entries = engine.list_dlq(Some(&cid), 10).await.expect("list_dlq");
    assert_eq!(dlq_entries.len(), 1);
    let dlq_id = dlq_entries[0].id.clone();

    // Flip SMSC back to OK before replaying so replay delivers cleanly, then purge a fresh DLQ entry.
    smsc.set_status(CommandStatus::EsmeRok);
    assert!(engine.replay_dlq(&dlq_id).await.expect("replay_dlq"));
    assert_eq!(
        engine.telemetry.dlq_replayed_total.load(Ordering::Relaxed),
        1
    );

    // Wait for replayed message to settle (SMSC captured 1 + 2 + 3(failed) + 4(replayed OK)),
    // then dead-letter one more to test purge_dlq counter.
    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() >= 4).await;
    smsc.set_status(CommandStatus::EsmeRinvdstadr);
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("teluser"),
                password: Some(CompactString::new("secret")),
                destination_addr: CompactString::new("628000000002"),
                content: Some("Will purge".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("submit for purge");

    common::wait_until(Duration::from_secs(5), || {
        engine.telemetry.dlq_enqueued_total.load(Ordering::Relaxed) >= 2
    })
    .await;
    let purged = engine.purge_dlq(Some(&cid)).await.expect("purge_dlq");
    assert_eq!(purged, 1);
    assert_eq!(engine.telemetry.dlq_purged_total.load(Ordering::Relaxed), 1);

    // 3. Unknown user failures trigger auth_ip_lockouts_total.
    let attacker_ip: IpAddr = "198.51.100.77".parse().unwrap();
    for _ in 0..30 {
        let _ = engine
            .submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::new("nobody"),
                    password: Some(CompactString::new("wrong")),
                    peer_ip: Some(attacker_ip),
                    destination_addr: CompactString::new("628123456789"),
                    content: Some("probe".to_owned()),
                    ..Default::default()
                },
            )
            .await;
    }
    assert!(
        engine
            .telemetry
            .auth_ip_lockouts_total
            .load(Ordering::Relaxed)
            >= 1,
        "repeated failures from one IP must increment auth_ip_lockouts_total"
    );

    engine.shutdown().await;
    wh_server.abort();
}
