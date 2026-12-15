mod common;

use axum::{Json, Router, http::StatusCode, routing::post};
use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use parking_lot::Mutex;
use smallvec::smallvec;
use smsg_core::{
    BindMode, Cid, CustomTlv, DlrLevel, GatewayError, HttpConnector, HttpMethod, MoConnectorRef,
    Money, TlvRule, TlvValueType, Uid,
};
use smsg_engine::{
    CdrConfig, EngineConfig, HttpDlrPayload, InterceptorClient, InterceptorMode,
    InterceptorPayload, InterceptorResponse, JASMIN_ACK_BODY, MtSource, MtSubmitRequest,
    submit_error_retrial_policy, throw_http_dlr,
};
use smsg_router::{FilterDef, InterceptorRule, MoRoute, MoRouteKind, MtRoute, MtRouteKind};
use smsg_sim::WebhookSink;
use smsg_smpp::{
    BindRequest, CommandId, CommandStatus, DataSm, DataSmResp, DeliverSm, Pdu, PduBody, PduHeader,
    SmppCodec, SubmitSm, Tlv, find_tlv, tlv_tag,
};
use smsg_sms::{DlrPduMode, SplitMethod, encode_text};
use smsg_store::{ConfigStore, InterceptorDirection, Ledger};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// ============================================================================
// Item 2: Bounded webhook body reads, permanent 4xx non-retry, 408/429 retry
// ============================================================================

#[tokio::test]
async fn webhook_thrower_stops_on_permanent_4xx_retries_408_429_and_caps_oversized_bodies() {
    let hits_400 = Arc::new(AtomicU32::new(0));
    let hits_403 = Arc::new(AtomicU32::new(0));
    let hits_410 = Arc::new(AtomicU32::new(0));
    let hits_408 = Arc::new(AtomicU32::new(0));
    let hits_429 = Arc::new(AtomicU32::new(0));
    let hits_big = Arc::new(AtomicU32::new(0));

    let h400 = hits_400.clone();
    let h403 = hits_403.clone();
    let h410 = hits_410.clone();
    let h408 = hits_408.clone();
    let h429 = hits_429.clone();
    let hbig = hits_big.clone();

    let app = Router::new()
        .route(
            "/r400",
            post(move || {
                let h = h400.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::BAD_REQUEST, "bad\r\nreq\x00body")
                }
            }),
        )
        .route(
            "/r403",
            post(move || {
                let h = h403.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::FORBIDDEN, "forbidden")
                }
            }),
        )
        .route(
            "/r410",
            post(move || {
                let h = h410.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::GONE, "gone")
                }
            }),
        )
        .route(
            "/r408",
            post(move || {
                let h = h408.clone();
                async move {
                    let prev = h.fetch_add(1, Ordering::SeqCst);
                    if prev == 0 {
                        (StatusCode::REQUEST_TIMEOUT, "timeout")
                    } else {
                        (StatusCode::OK, JASMIN_ACK_BODY)
                    }
                }
            }),
        )
        .route(
            "/r429",
            post(move || {
                let h = h429.clone();
                async move {
                    let prev = h.fetch_add(1, Ordering::SeqCst);
                    if prev == 0 {
                        (StatusCode::TOO_MANY_REQUESTS, "slow down")
                    } else {
                        (StatusCode::OK, JASMIN_ACK_BODY)
                    }
                }
            }),
        )
        .route(
            "/oversized",
            post(move || {
                let h = hbig.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    // 1 MiB body — far above the 4 KiB thrower cap and 256 KiB interceptor cap.
                    (StatusCode::OK, "X".repeat(1024 * 1024))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel_bg.cancelled().await })
            .await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        dlr_max_retries: 2,
        dlr_retry_delay_secs: 0,
        ..Default::default()
    };
    let payload = HttpDlrPayload {
        id: Uuid::now_v7(),
        id_smsc: CompactString::const_new("sm-1"),
        message_status: CompactString::const_new("DELIVRD"),
        level: DlrLevel::TerminalOnly,
        connector: Cid::new("smsc1").unwrap(),
        sub: None,
        dlvrd: None,
        submit_date: None,
        done_date: None,
        err: None,
        text: None,
    };

    // Permanent 4xx (400, 403, 410): stop immediately after 1 attempt.
    assert!(
        !throw_http_dlr(
            &format!("http://{addr}/r400"),
            HttpMethod::Post,
            &payload,
            None,
            &cfg
        )
        .await
    );
    assert!(
        !throw_http_dlr(
            &format!("http://{addr}/r403"),
            HttpMethod::Post,
            &payload,
            None,
            &cfg
        )
        .await
    );
    assert!(
        !throw_http_dlr(
            &format!("http://{addr}/r410"),
            HttpMethod::Post,
            &payload,
            None,
            &cfg
        )
        .await
    );
    assert_eq!(hits_400.load(Ordering::SeqCst), 1);
    assert_eq!(hits_403.load(Ordering::SeqCst), 1);
    assert_eq!(hits_410.load(Ordering::SeqCst), 1);

    // Transient 408 and 429: retry and succeed on 2nd attempt.
    assert!(
        throw_http_dlr(
            &format!("http://{addr}/r408"),
            HttpMethod::Post,
            &payload,
            None,
            &cfg
        )
        .await
    );
    assert!(
        throw_http_dlr(
            &format!("http://{addr}/r429"),
            HttpMethod::Post,
            &payload,
            None,
            &cfg
        )
        .await
    );
    assert_eq!(hits_408.load(Ordering::SeqCst), 2);
    assert_eq!(hits_429.load(Ordering::SeqCst), 2);

    // Oversized 1 MiB body is safely capped and rejected without OOM.
    let single_cfg = EngineConfig {
        dlr_max_retries: 0,
        ..cfg
    };
    assert!(
        !throw_http_dlr(
            &format!("http://{addr}/oversized"),
            HttpMethod::Post,
            &payload,
            None,
            &single_cfg
        )
        .await
    );
    assert_eq!(hits_big.load(Ordering::SeqCst), 1);

    // Interceptor client rejects >256 KiB JSON response body cleanly.
    let int_client = InterceptorClient::try_new_with_signing(true, vec![], None).unwrap();
    let rule = InterceptorRule {
        order: 1,
        filters: vec![],
        url: format!("http://{addr}/oversized"),
        timeout_ms: 3000,
        fail_open: false,
    };
    let mut mt = smsg_core::RoutableMt {
        uid: Uid::new_unchecked("u1"),
        gid: smsg_core::Gid::new_unchecked("g1"),
        username: CompactString::const_new("u1"),
        source_addr: CompactString::const_new("ACME"),
        destination_addr: CompactString::const_new("628123"),
        short_message: Bytes::from_static(b"hi"),
        data_coding: 0,
        esm_class: 0,
        priority_flag: 0,
        registered_delivery: 0,
        validity_period: None,
        schedule_delivery_time: None,
        protocol_id: 0,
        replace_if_present_flag: 0,
        sm_default_msg_id: 0,
        service_type: CompactString::default(),
        source_addr_ton: 5,
        source_addr_npi: 0,
        dest_addr_ton: 1,
        dest_addr_npi: 1,
        tags: smallvec![],
        custom_tlvs: smallvec![],
        locks: smsg_core::PduParamLocks::empty(),
        datetime: chrono::Utc::now(),
    };
    let int_res = int_client
        .intercept_mt(&rule, InterceptorMode::Send, &mut mt)
        .await;
    assert!(matches!(int_res, Err(GatewayError::InterceptorFailed(_))));

    cancel.cancel();
}

// ============================================================================
// Item 3: Refund upfront charge & submit_sm_count vs refund_on_permanent_failure=false
// ============================================================================

#[tokio::test]
async fn refund_on_permanent_failure_true_and_false_both_release_late_escrow() {
    for refund_enabled in [true, false] {
        let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRinvdstadr).await;
        let cfg = EngineConfig {
            refund_on_permanent_failure: refund_enabled,
            ..Default::default()
        };
        let (_dir, engine) = common::open_test_engine(cfg).await;
        let cid = common::upsert_smpp_connector(&engine, "smsc_ref", smsc.local_addr, |_| {}).await;
        common::upsert_mt_route(
            &engine,
            &MtRoute {
                order: 0,
                filters: vec![],
                kind: MtRouteKind::Default(cid.clone()),
                rate: Money::from_f64_rounded(1.0),
            },
        )
        .await;
        common::upsert_group_and_user(&engine, "g1", "u_ref", "ref_user", "pw", |u| {
            u.mt.quotas.balance = Some(Money::from_f64_rounded(2.0));
            u.mt.quotas.submit_sm_count = Some(5);
            u.mt.quotas.early_decrement_percent = Some(40); // 0.40 early, 0.60 late escrow
        })
        .await;
        engine.reload_snapshot().await.unwrap();
        common::wait_connector_bound(&engine, &cid).await;

        engine
            .submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::const_new("ref_user"),
                    password: Some(CompactString::const_new("pw")),
                    destination_addr: CompactString::const_new("628999000"),
                    content: Some("will fail".to_owned()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let uid = Uid::new_unchecked("u_ref");
        // Wait for permanent rejection + dead-lettering + refund/escrow release.
        common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() == 1).await;
        let expected_bal = if refund_enabled {
            Money::from_f64_rounded(2.0)
        } else {
            Money::from_f64_rounded(1.6)
        };
        let expected_sms = if refund_enabled { 5 } else { 4 };
        common::wait_until(Duration::from_secs(5), || {
            let q = engine.ledger.get_quotas(&uid).unwrap();
            q.balance == Some(expected_bal) && q.submit_sm_count == Some(expected_sms)
        })
        .await;

        // Now switch SMSC to OK and verify late escrow was actually released (user with 1.60
        // balance can still afford a 1.00 SMS, proving the 0.60 escrow wasn't leaked!).
        smsc.set_status(CommandStatus::EsmeRok);
        engine
            .submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::const_new("ref_user"),
                    password: Some(CompactString::const_new("pw")),
                    destination_addr: CompactString::const_new("628999001"),
                    content: Some("now ok".to_owned()),
                    ..Default::default()
                },
            )
            .await
            .expect("second submit should succeed with late escrow released");

        let expected_after = expected_bal - Money::from_f64_rounded(1.0);
        common::wait_until(Duration::from_secs(5), || {
            engine.ledger.get_quotas(&uid).and_then(|q| q.balance) == Some(expected_after)
        })
        .await;

        engine.shutdown().await;
        smsc.shutdown();
    }
}

// ============================================================================
// Item 5: Ingress authz, bulk auth, set_hex_content, enumeration throttling,
//         post-authz validate_webhook_url, per-segment TPS, NUL/addr validation,
//         decoded MtValueFilters::content, apply_ton_npi_on_unknown=false
// ============================================================================

#[tokio::test]
async fn ingress_authz_validation_enumeration_per_segment_tps_and_decoded_value_filters() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_ing", smsc.local_addr, |c| {
        c.source_addr_ton = 2;
        c.source_addr_npi = 1;
        c.apply_ton_npi_on_unknown = false;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::ZERO,
        },
    )
    .await;

    // User 1: no http_send, no http_bulk, no set_hex_content
    common::upsert_group_and_user(&engine, "g1", "u_restricted", "restricted", "pw", |u| {
        u.mt.authorizations.http_send = false;
        u.mt.authorizations.http_bulk = false;
        u.mt.authorizations.http_balance = true;
        u.mt.authorizations.set_hex_content = false;
    })
    .await;

    // User 2: http_bulk=true, content filter matching Unicode + GSM-7 special chars
    common::upsert_group_and_user(&engine, "g1", "u_bulk", "bulk_user", "pw", |u| {
        u.mt.authorizations.http_bulk = true;
        u.mt.authorizations.set_hex_content = false;
        u.mt.value_filters.content = "(OTP|مرحبا|\\$5 @home)".to_owned();
    })
    .await;

    // User 3: dedicated per-segment http_throughput=2.0 test user
    common::upsert_group_and_user(&engine, "g1", "u_tps", "tps_user", "pw", |u| {
        u.mt.quotas.http_throughput = Some(2.0);
        u.mt.value_filters.content = "(OTP|مرحبا|price \\$5 @home)".to_owned();
    })
    .await;

    engine.reload_snapshot().await.unwrap();
    common::wait_connector_bound(&engine, &cid).await;

    // 1. authorize_http_bulk enforces http_bulk (NOT http_balance)
    let err = engine
        .authorize_http_bulk("restricted", "pw", None)
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::Authorization(_)));
    let ok_uid = engine
        .authorize_http_bulk("bulk_user", "pw", None)
        .await
        .unwrap();
    assert_eq!(ok_uid.as_str(), "u_bulk");

    // 2. http_send=false fails with Authorization BEFORE SSRF validate_webhook_url runs
    let err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("restricted"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628123456"),
                content: Some("hello".to_owned()),
                dlr: Some(true),
                dlr_url: Some("http://127.0.0.1:9999/ssrf".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, GatewayError::Authorization(_)),
        "expected Authorization before SSRF check, got {err:?}"
    );

    // 3. HTTP raw_short_message enforces set_hex_content
    let err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("bulk_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628123456"),
                raw_short_message: Some(Bytes::from_static(b"OTP raw")),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::Authorization(_)));

    // 4. Embedded NUL, >20-octet dest, >11-septet alphanumeric sender (TON=5) rejected
    let err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("bulk_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::new("62812\x00345"),
                content: Some("OTP 123".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::InvalidDestAddr(_)));

    let err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("bulk_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::new("123456789012345678901"), // 21 octets
                content: Some("OTP 123".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::InvalidDestAddr(_)));

    let err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("bulk_user"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::new("TOOLONGSENDER1")), // 14 septets > 11
                source_addr_ton: Some(5),
                source_addr_npi: Some(0),
                destination_addr: CompactString::const_new("628123456"),
                content: Some("OTP 123".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::InvalidSourceAddr(_)));

    // 5. Unknown username triggers auth_cache failure recording & IP lockout
    let probe_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    for _ in 0..25 {
        let _ = engine
            .authorize_http_bulk("no_such_user", "bad", Some(probe_ip))
            .await;
    }
    assert!(
        engine.auth_cache.is_ip_blocked(probe_ip),
        "unknown-username probing should trigger IP lockout"
    );

    // 6. Per-segment http_throughput (tps=2.0): a 3-part SMS (> burst 2) is rejected,
    //    while UCS-2 Arabic ("مرحبا") & GSM-7 special chars ("$5 @home") pass decoded value filter!
    let err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("tps_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628123456"),
                // > 306 GSM-7 chars => 3 segments, exceeding tps=2.0
                content: Some(format!("OTP {}", "A".repeat(320))),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, GatewayError::ThroughputExceeded),
        "3-part SMS must fail tps=2.0 rate limiter, got {err:?}"
    );

    // Submit 1-part UCS-2 Arabic ("مرحبا") + 1-part GSM-7 special chars ("$5 @home") with empty source_addr
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("tps_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628123456"),
                content: Some("مرحبا".to_owned()),
                coding: Some(8),
                ..Default::default()
            },
        )
        .await
        .expect("UCS-2 Arabic must pass decoded MtValueFilters::content");

    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("tps_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628123457"),
                content: Some("price $5 @home".to_owned()),
                coding: Some(0),
                ..Default::default()
            },
        )
        .await
        .expect("GSM-7 special chars must pass decoded MtValueFilters::content");

    // 3rd immediate submission consumes past tps=2.0 burst -> ThroughputExceeded
    let err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("tps_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628123458"),
                content: Some("OTP 3".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::ThroughputExceeded));

    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() == 2).await;
    // Empty source_addr must have (0, 0) TON/NPI instead of connector's (2, 1)!
    for pdu in smsc.captured_pdus() {
        assert_eq!(pdu.source_addr.as_str(), "");
        assert_eq!(pdu.source_addr_ton, 0);
        assert_eq!(pdu.source_addr_npi, 0);
    }

    // 7. apply_ton_npi_on_unknown = false preserves raw ESME (0, 0) TON/NPI
    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "bulk_user", "pw").await;
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ACME"),
            source_addr_ton: 0,
            source_addr_npi: 0,
            destination_addr: CompactString::const_new("628123459"),
            dest_addr_ton: 0,
            dest_addr_npi: 0,
            short_message: Bytes::from_static(b"OTP raw00"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);
    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() == 3).await;
    let p_smpp = smsc
        .captured_pdus()
        .into_iter()
        .find(|p| p.short_message.as_ref() == b"OTP raw00")
        .unwrap();
    assert_eq!(p_smpp.source_addr_ton, 0);
    assert_eq!(p_smpp.source_addr_npi, 0);
    assert_eq!(p_smpp.dest_addr_ton, 0);
    assert_eq!(p_smpp.dest_addr_npi, 0);

    smpps_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

// ============================================================================
// Item 6: Route fallthrough, MORE_MESSAGES_TO_SEND gate, MAX_SHORT_MESSAGE_LEN=254,
//         TLV validation, cfg.data_coding, ESME_RX_T_APPN, single Level-1 HTTP DLR,
//         BoundRx excluded from is_bound
// ============================================================================

#[tokio::test]
async fn routing_fallthrough_tlv_rules_more_messages_gate_and_single_level1_multipart_dlr() {
    let smsc_backup = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let smsc_rx_only = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let sink = WebhookSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        long_content_split: SplitMethod::Sar,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    // Top-order connector is BoundRx-only (must NOT be treated as submittable by is_bound!)
    let cid_rx = common::upsert_smpp_connector(&engine, "smsc_rx", smsc_rx_only.local_addr, |c| {
        c.bind_mode = BindMode::Receiver;
    })
    .await;

    // Backup connector: send_more_messages_to_send=false, required DLT TLV 0x1400, default data_coding=8
    let cid_bak = common::upsert_smpp_connector(&engine, "smsc_bak", smsc_backup.local_addr, |c| {
        c.send_more_messages_to_send = false;
        c.data_coding = 8;
        c.custom_tlvs = vec![TlvRule {
            tag: 0x1400,
            value_type: TlvValueType::OctetString,
            required: true,
            max_length: None,
        }];
    })
    .await;

    // Order 100 -> BoundRx-only connector; Order 10 -> backup healthy TX/TRX connector
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 100,
            filters: vec![FilterDef::DestinationAddr("^628".into())],
            kind: MtRouteKind::Static(cid_rx.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 10,
            filters: vec![FilterDef::DestinationAddr("^628".into())],
            kind: MtRouteKind::Static(cid_bak.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    common::upsert_group_and_user(&engine, "g1", "u_r6", "r6_user", "pw", |_| {}).await;

    engine.reload_snapshot().await.unwrap();
    common::wait_connector_bound(&engine, &cid_bak).await;
    // Wait until RX-only connector actually binds as Receiver, then assert is_bound() == false!
    common::wait_until(Duration::from_secs(5), || {
        engine
            .connectors
            .list_connector_states()
            .iter()
            .any(|(c, states)| c == &cid_rx && states.iter().any(|s| s.is_bound()))
    })
    .await;
    assert!(
        !engine.connectors.is_bound(&cid_rx),
        "BoundRx-only connector must return is_bound()==false for MT routing"
    );

    // ESME_RX_T_APPN (0x64) is in submit_error_retrial_policy
    assert_eq!(
        submit_error_retrial_policy(CommandStatus::EsmeRxTAppn),
        Some((2, 30))
    );

    // Missing required TLV 0x1400 rejected by validate_tlvs
    let err = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("r6_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("6285550001"),
                content: Some("missing tlv".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::Validation(_)));

    // Valid 3-part UCS-2 (via connector default data_coding=8) with required TLV 0x1400 and dlr-level=1:
    // - falls through order 100 (BoundRx-only) -> order 10 (cid_bak)
    // - encodes with data_coding=8
    // - omits MORE_MESSAGES_TO_SEND (0x0426)
    // - fires Level-1 HTTP DLR EXACTLY ONCE (not 3 times!)
    let res = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("r6_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("6285550002"),
                content: Some("A".repeat(150)), // 150 UCS-2 chars => 3 parts (67+67+16)
                dlr: Some(true),
                dlr_level: Some(1),
                dlr_url: Some(format!("{}/dlr", sink.base_url())),
                dlr_method: Some(HttpMethod::Post),
                custom_tlvs: smallvec![
                    CustomTlv {
                        tag: 0x1400,
                        value_type: TlvValueType::OctetString,
                        value: Bytes::from_static(b"PE123"),
                    },
                    // Attempted duplicate 0x0424 custom TLV must be stripped
                    CustomTlv {
                        tag: tlv_tag::MESSAGE_PAYLOAD,
                        value_type: TlvValueType::OctetString,
                        value: Bytes::from_static(b"rogue"),
                    },
                ],
                ..Default::default()
            },
        )
        .await
        .expect("fallthrough submit_mt");
    assert_eq!(res.parts, 3);

    common::wait_until(Duration::from_secs(5), || {
        smsc_backup.captured_pdus().len() == 3
    })
    .await;
    for pdu in smsc_backup.captured_pdus() {
        assert_eq!(
            pdu.data_coding, 8,
            "connector default data_coding=8 applied"
        );
        assert!(
            find_tlv(&pdu.tlvs, tlv_tag::MORE_MESSAGES_TO_SEND).is_none(),
            "MORE_MESSAGES_TO_SEND must be omitted when send_more_messages_to_send=false"
        );
        assert!(
            find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_PAYLOAD).is_none(),
            "rogue 0x0424 custom TLV must be stripped when <=254B"
        );
        assert_eq!(
            find_tlv(&pdu.tlvs, 0x1400).map(|t| t.value.as_ref()),
            Some(b"PE123".as_slice())
        );
    }

    // Wait for Level-1 DLR and assert it fired EXACTLY ONCE for the 3-part message!
    common::wait_until(Duration::from_secs(5), || sink.stats().total_dlr == 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        sink.stats().total_dlr,
        1,
        "Level-1 HTTP DLR must fire ONCE per logical multipart SMS, not N times"
    );

    engine.shutdown().await;
    sink.shutdown();
    smsc_backup.shutdown();
    smsc_rx_only.shutdown();
}

// ============================================================================
// Item 7: UTF-16BE DLR, custom/vendor TLVs preserved, failure-only rd=0x02,
//         intermediate 0x20 + 0x10, DlrPduMode::DataSm
// ============================================================================

#[tokio::test]
async fn dlr_utf16_vendor_tlvs_failure_only_intermediate_and_data_sm_mode() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;

    let dlr_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let dlr_cap = dlr_bodies.clone();
    let app = Router::new().route(
        "/dlr",
        post(move |body: String| {
            let cap = dlr_cap.clone();
            async move {
                cap.lock().push(body);
                (StatusCode::OK, JASMIN_ACK_BODY)
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dlr_hook_addr = listener.local_addr().unwrap();
    let dlr_hook_cancel = CancellationToken::new();
    let dlr_hook_bg = dlr_hook_cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { dlr_hook_bg.cancelled().await })
            .await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        dlr_pdu_mode: DlrPduMode::DataSm,
        cdr: CdrConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;
    let cid = common::upsert_smpp_connector(&engine, "smsc_dlr7", smsc.local_addr, |_| {}).await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    common::upsert_group_and_user(&engine, "g1", "u_dlr7", "dlr7_user", "pw", |_| {}).await;
    engine.reload_snapshot().await.unwrap();
    common::wait_connector_bound(&engine, &cid).await;

    // 1. HTTP MT -> carrier sends UTF-16BE (coding=8) DLR with vendor TLV 0x1411 & 0x0423.
    let res = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("dlr7_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628777111"),
                content: Some("hello".to_owned()),
                dlr: Some(true),
                dlr_level: Some(2),
                dlr_url: Some(format!("http://{dlr_hook_addr}/dlr")),
                dlr_method: Some(HttpMethod::Post),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() == 1).await;
    // CapturingSmsc assigns sequential hex IDs starting at "5000".
    let utf16_dlr_text = "id:5000 sub:001 dlvrd:001 submit date:2612071200 done date:2612071201 stat:DELIVRD err:000 text:ok";
    let utf16_bytes = encode_text(utf16_dlr_text, 8).unwrap();
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628777111"),
        destination_addr: CompactString::const_new("ACME"),
        esm_class: 0x04,
        data_coding: 8,
        short_message: utf16_bytes,
        tlvs: vec![
            Tlv::octet_string(0x1411, Bytes::from_static(b"OP-META")),
            Tlv::octet_string(tlv_tag::NETWORK_ERROR_CODE, Bytes::from_static(&[3, 0, 0])),
        ],
        ..Default::default()
    });

    common::wait_until(Duration::from_secs(5), || dlr_bodies.lock().len() == 1).await;
    let dlr_payload = dlr_bodies.lock()[0].clone();
    assert!(
        dlr_payload.contains("message_status=DELIVRD"),
        "UTF-16BE DLR must correlate and dispatch: {dlr_payload}"
    );
    assert!(
        dlr_payload.contains("custom_tlvs="),
        "DLR webhook must include preserved vendor/network TLVs: {dlr_payload}"
    );
    engine.cdr.flush().await;
    let dlr_cdr = engine
        .cdr
        .recent(10)
        .into_iter()
        .find(|e| e.kind == smsg_engine::CdrEventKind::DlrUpdated && e.msg_id == res.msg_id)
        .expect("DlrUpdated CDR event");
    assert!(dlr_cdr.custom_tlvs.iter().any(|t| t.tag == 0x1411));
    assert!(
        dlr_cdr
            .custom_tlvs
            .iter()
            .any(|t| t.tag == tlv_tag::NETWORK_ERROR_CODE)
    );

    // 2. SMPP ESME with DlrPduMode::DataSm, failure-only (rd=0x02) + intermediate (0x10)
    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut stream = TcpStream::connect(smpps_addr).await.unwrap();
    let mut codec = SmppCodec::default();
    let mut rbuf = BytesMut::with_capacity(4096);
    let mut wbuf = BytesMut::with_capacity(4096);

    async fn send_raw(
        stream: &mut TcpStream,
        codec: &mut SmppCodec,
        wbuf: &mut BytesMut,
        pdu: Pdu,
    ) {
        wbuf.clear();
        codec.encode(&pdu, wbuf).unwrap();
        stream.write_all(wbuf).await.unwrap();
    }
    let mut seq = 1u32;
    send_raw(
        &mut stream,
        &mut codec,
        &mut wbuf,
        Pdu {
            header: PduHeader::new(CommandId::BindTransceiver, CommandStatus::EsmeRok, seq),
            body: PduBody::BindRequest(BindRequest {
                system_id: CompactString::const_new("dlr7_user"),
                password: CompactString::const_new("pw"),
                interface_version: 0x34,
                ..Default::default()
            }),
        },
    )
    .await;
    seq += 1;
    // Read BindResp
    loop {
        if let Some(p) = codec.decode(&mut rbuf).unwrap() {
            assert_eq!(p.header.command_id, CommandId::BindTransceiverResp);
            assert_eq!(p.header.command_status, CommandStatus::EsmeRok);
            break;
        }
        stream.read_buf(&mut rbuf).await.unwrap();
    }

    // Submit with registered_delivery = 0x12 (0x02 failure-only + 0x10 intermediate notifications)
    send_raw(
        &mut stream,
        &mut codec,
        &mut wbuf,
        Pdu {
            header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, seq),
            body: PduBody::SubmitSm(Box::new(SubmitSm {
                source_addr: CompactString::const_new("ACME"),
                destination_addr: CompactString::const_new("628777222"),
                registered_delivery: 0x12,
                short_message: Bytes::from_static(b"data_sm test"),
                ..Default::default()
            })),
        },
    )
    .await;
    // Read SubmitSmResp
    let esme_msg_id = loop {
        if let Some(p) = codec.decode(&mut rbuf).unwrap() {
            assert_eq!(p.header.command_id, CommandId::SubmitSmResp);
            let PduBody::SubmitSmResp(r) = p.body else {
                panic!("expected SubmitSmResp");
            };
            break r.message_id;
        }
        stream.read_buf(&mut rbuf).await.unwrap();
    };
    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() == 2).await;

    // 2a. Inject intermediate notification (esm_class = 0x20, stat:ENROUTE) -> MUST arrive as DataSm!
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628777222"),
        destination_addr: CompactString::const_new("ACME"),
        esm_class: 0x20,
        short_message: Bytes::from_static(
            b"id:5001 sub:001 dlvrd:000 submit date:2612071200 done date:2612071200 stat:ENROUTE err:000 text:in-flight",
        ),
        tlvs: vec![Tlv::octet_string(0x1411, Bytes::from_static(b"INTER"))],
        ..Default::default()
    });

    let inter_pdu: DataSm = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(p) = codec.decode(&mut rbuf).unwrap() {
                assert_eq!(
                    p.header.command_id,
                    CommandId::DataSm,
                    "DlrPduMode::DataSm must deliver actual DataSm PDU"
                );
                let dseq = p.header.sequence_number;
                let PduBody::DataSm(d) = p.body else {
                    panic!("expected DataSm body");
                };
                wbuf.clear();
                codec
                    .encode(
                        &Pdu {
                            header: PduHeader::new(
                                CommandId::DataSmResp,
                                CommandStatus::EsmeRok,
                                dseq,
                            ),
                            body: PduBody::DataSmResp(DataSmResp::default()),
                        },
                        &mut wbuf,
                    )
                    .unwrap();
                stream.write_all(&wbuf).await.unwrap();
                return *d;
            }
            stream.read_buf(&mut rbuf).await.unwrap();
        }
    })
    .await
    .expect("receive intermediate DataSm DLR");
    assert_eq!(inter_pdu.esm_class, 0x20);
    assert_eq!(
        find_tlv(&inter_pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID)
            .map(Tlv::as_c_str_lossy)
            .as_deref(),
        Some(esme_msg_id.as_str())
    );
    assert_eq!(
        find_tlv(&inter_pdu.tlvs, 0x1411).map(|t| t.value.as_ref()),
        Some(b"INTER".as_slice())
    );

    // 2b. Inject non-failure ACCEPTD (esm_class=0x04) with rd=0x02 -> MUST be suppressed!
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628777222"),
        destination_addr: CompactString::const_new("ACME"),
        esm_class: 0x04,
        short_message: Bytes::from_static(
            b"id:5001 sub:001 dlvrd:000 submit date:2612071200 done date:2612071200 stat:ACCEPTD err:000 text:ok",
        ),
        ..Default::default()
    });
    // 2c. Then inject failure UNDELIV -> MUST be delivered!
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628777222"),
        destination_addr: CompactString::const_new("ACME"),
        esm_class: 0x04,
        short_message: Bytes::from_static(
            b"id:5001 sub:001 dlvrd:000 submit date:2612071200 done date:2612071201 stat:UNDELIV err:005 text:fail",
        ),
        ..Default::default()
    });

    let fail_pdu: DataSm = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(p) = codec.decode(&mut rbuf).unwrap() {
                assert_eq!(p.header.command_id, CommandId::DataSm);
                let PduBody::DataSm(d) = p.body else {
                    panic!("expected DataSm");
                };
                return *d;
            }
            stream.read_buf(&mut rbuf).await.unwrap();
        }
    })
    .await
    .expect("receive UNDELIV DataSm");
    // MESSAGE_STATE == 5 (UNDELIVERABLE), proving ACCEPTD (state=6) was suppressed!
    assert_eq!(
        find_tlv(&fail_pdu.tlvs, tlv_tag::MESSAGE_STATE).and_then(Tlv::as_u8),
        Some(5)
    );

    smpps_cancel.cancel();
    dlr_hook_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

// ============================================================================
// Item 8: Pre-route/pre-interceptor multipart MO reassembly, mixed FailoverMO,
//         non-vendor MO TLVs, deliver_mo_to_smpps message_payload, non-HOL slow webhook
// ============================================================================

#[tokio::test]
async fn mo_pre_route_reassembly_mixed_failover_tlvs_message_payload_and_no_hol_blocking() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;

    let intercepted_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let int_cap = intercepted_bodies.clone();
    let mo_hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mo_cap = mo_hits.clone();
    let dlr_hits = Arc::new(AtomicU32::new(0));
    let dlr_cap = dlr_hits.clone();

    let app = Router::new()
        .route(
            "/mo_intercept",
            post(move |Json(p): Json<InterceptorPayload>| {
                let cap = int_cap.clone();
                async move {
                    let bytes = hex::decode(&p.short_message_hex).unwrap_or_default();
                    cap.lock()
                        .push(String::from_utf8_lossy(&bytes).into_owned());
                    Json(InterceptorResponse::default())
                }
            }),
        )
        .route(
            "/mo_backup",
            post(move |body: String| {
                let cap = mo_cap.clone();
                async move {
                    cap.lock().push(body);
                    (StatusCode::OK, JASMIN_ACK_BODY)
                }
            }),
        )
        .route(
            "/mo_slow",
            post(|| async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                (StatusCode::OK, JASMIN_ACK_BODY)
            }),
        )
        .route(
            "/dlr_fast",
            post(move || {
                let h = dlr_cap.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, JASMIN_ACK_BODY)
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = listener.local_addr().unwrap();
    let hook_cancel = CancellationToken::new();
    let hook_bg = hook_cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { hook_bg.cancelled().await })
            .await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        mo_max_retries: 0,
        dlr_max_retries: 0,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;
    let cid = common::upsert_smpp_connector(&engine, "smsc_mo8", smsc.local_addr, |_| {}).await;

    let http_dead = Cid::new("http_dead").unwrap();
    common::upsert_http_connector(
        &engine,
        &HttpConnector {
            cid: http_dead.clone(),
            base_url: format!("http://{hook_addr}/nonexistent_404"),
            method: HttpMethod::Post,
        },
    )
    .await;
    let http_bak = Cid::new("http_bak").unwrap();
    common::upsert_http_connector(
        &engine,
        &HttpConnector {
            cid: http_bak.clone(),
            base_url: format!("http://{hook_addr}/mo_backup"),
            method: HttpMethod::Post,
        },
    )
    .await;
    let http_slow = Cid::new("http_slow").unwrap();
    common::upsert_http_connector(
        &engine,
        &HttpConnector {
            cid: http_slow.clone(),
            base_url: format!("http://{hook_addr}/mo_slow"),
            method: HttpMethod::Post,
        },
    )
    .await;

    common::upsert_group_and_user(&engine, "g1", "u_mo8", "esme_mo8", "pw", |_| {}).await;

    // MO interceptor on shortcode 2001 (must see clean reassembled body WITHOUT UDH!)
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mo,
        &InterceptorRule {
            order: 50,
            filters: vec![FilterDef::DestinationAddr("^2001$".into())],
            url: format!("http://{hook_addr}/mo_intercept"),
            timeout_ms: 2000,
            fail_open: false,
        },
    )
    .await;

    // FailoverMO on ShortMessage "^HELLO WORLD" -> [Http("http_dead"), Http("http_bak")]
    common::upsert_mo_route(
        &engine,
        &MoRoute {
            order: 100,
            filters: vec![
                FilterDef::DestinationAddr("^2001$".into()),
                FilterDef::ShortMessage("^HELLO WORLD".into()),
            ],
            kind: MoRouteKind::Failover(vec![
                MoConnectorRef::Http(http_dead.clone()),
                MoConnectorRef::Http(http_bak.clone()),
            ]),
        },
    )
    .await;
    // Shortcode 2002 -> slow HTTP webhook (tests non-HOL blocking)
    common::upsert_mo_route(
        &engine,
        &MoRoute {
            order: 80,
            filters: vec![FilterDef::DestinationAddr("^2002$".into())],
            kind: MoRouteKind::Static(MoConnectorRef::Http(http_slow.clone())),
        },
    )
    .await;
    // Shortcode 2003 -> bound SMPP ESME (tests message_payload 0x0424 <=254B & >254B)
    common::upsert_mo_route(
        &engine,
        &MoRoute {
            order: 70,
            filters: vec![FilterDef::DestinationAddr("^2003$".into())],
            kind: MoRouteKind::Static(MoConnectorRef::Smpps(CompactString::const_new("esme_mo8"))),
        },
    )
    .await;
    // MT route so we can submit a message for the fast-DLR test
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::ZERO,
        },
    )
    .await;

    engine.reload_snapshot().await.unwrap();
    common::wait_connector_bound(&engine, &cid).await;

    // 1. Send 2-part UDH-concatenated MO ("HELLO " + "WORLD!") with non-vendor TLV 0x0501 (USSD)
    let mut seg1 = vec![0x05, 0x00, 0x03, 0x2A, 0x02, 0x01];
    seg1.extend_from_slice(b"HELLO ");
    let mut seg2 = vec![0x05, 0x00, 0x03, 0x2A, 0x02, 0x02];
    seg2.extend_from_slice(b"WORLD!");

    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628801"),
        destination_addr: CompactString::const_new("2001"),
        esm_class: 0x40, // UDHI
        short_message: Bytes::from(seg2),
        tlvs: vec![Tlv::u8(tlv_tag::USSD_SERVICE_OP, 2)],
        ..Default::default()
    });
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628801"),
        destination_addr: CompactString::const_new("2001"),
        esm_class: 0x40, // UDHI
        short_message: Bytes::from(seg1),
        tlvs: vec![Tlv::u8(tlv_tag::USSD_SERVICE_OP, 2)],
        ..Default::default()
    });

    common::wait_until(Duration::from_secs(5), || mo_hits.lock().len() == 1).await;
    assert_eq!(
        intercepted_bodies.lock().as_slice(),
        &["HELLO WORLD!".to_owned()],
        "MO interceptor must receive clean reassembled text without binary UDH prefix"
    );
    let mo_body = mo_hits.lock()[0].clone();
    assert!(
        mo_body.contains("content=HELLO+WORLD%21") || mo_body.contains("content=HELLO%20WORLD%21")
    );
    assert!(
        mo_body.contains("custom_tlvs="),
        "non-vendor TLV 0x0501 must be preserved on HTTP MO webhook: {mo_body}"
    );

    // 2. SMPP ESME message_payload handling: <=254B (no duplicate 0x0424) and >254B (via 0x0424)
    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_mo8", "pw").await;

    // 2a. Upstream MO with 20-byte body in message_payload (0x0424) -> ESME gets short_message, NO 0x0424
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628802"),
        destination_addr: CompactString::const_new("2003"),
        short_message: Bytes::new(),
        tlvs: vec![Tlv::octet_string(
            tlv_tag::MESSAGE_PAYLOAD,
            Bytes::from_static(b"short-in-payload"),
        )],
        ..Default::default()
    });
    let d1 = esme.recv_deliver_sm(Duration::from_secs(5)).await;
    assert_eq!(d1.short_message.as_ref(), b"short-in-payload");
    assert!(
        find_tlv(&d1.tlvs, tlv_tag::MESSAGE_PAYLOAD).is_none(),
        "<=254B MO must not emit duplicate message_payload TLV"
    );

    // 2b. Upstream MO with 300-byte body in message_payload (0x0424) -> ESME gets empty short_message + 0x0424
    let big_mo = vec![b'M'; 300];
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628803"),
        destination_addr: CompactString::const_new("2003"),
        short_message: Bytes::new(),
        tlvs: vec![Tlv::octet_string(
            tlv_tag::MESSAGE_PAYLOAD,
            Bytes::from(big_mo.clone()),
        )],
        ..Default::default()
    });
    let d2 = esme.recv_deliver_sm(Duration::from_secs(5)).await;
    assert!(d2.short_message.is_empty());
    assert_eq!(
        find_tlv(&d2.tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.as_ref()),
        Some(big_mo.as_slice())
    );

    // 3. Slow 2s HTTP MO webhook on shortcode 2002 must NOT HOL-block an immediate DLR on the same bind!
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("esme_mo8"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628804"),
                content: Some("fast dlr".to_owned()),
                dlr: Some(true),
                dlr_level: Some(2),
                dlr_url: Some(format!("http://{hook_addr}/dlr_fast")),
                dlr_method: Some(HttpMethod::Post),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() == 1).await;

    let t0 = Instant::now();
    // Send slow MO FIRST, then immediately send DLR right behind it on the same bind.
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628805"),
        destination_addr: CompactString::const_new("2002"),
        short_message: Bytes::from_static(b"slow"),
        ..Default::default()
    });
    smsc.inject_deliver_sm(DeliverSm {
        source_addr: CompactString::const_new("628804"),
        destination_addr: CompactString::const_new("ACME"),
        esm_class: 0x04,
        short_message: Bytes::from_static(
            b"id:5000 sub:001 dlvrd:001 submit date:2612071200 done date:2612071201 stat:DELIVRD err:000 text:ok",
        ),
        ..Default::default()
    });

    common::wait_until(Duration::from_secs(5), || {
        dlr_hits.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(
        t0.elapsed() < Duration::from_millis(1200),
        "DLR should arrive without being HOL-blocked by 2s slow MO webhook (elapsed={:?})",
        t0.elapsed()
    );

    smpps_cancel.cancel();
    hook_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

// ============================================================================
// Item 9: Extended webhook interceptor mutations + PduParamLocks
// ============================================================================

#[tokio::test]
async fn mt_interceptor_mutates_service_type_ton_npi_priority_validity_esm_and_respects_locks() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let app = Router::new().route(
        "/mutate",
        post(|Json(_p): Json<InterceptorPayload>| async {
            Json(InterceptorResponse {
                set_source_addr: Some(CompactString::const_new("BRANDX")),
                set_service_type: Some(CompactString::const_new("CMT")),
                set_source_addr_ton: Some(5),
                set_source_addr_npi: Some(0),
                set_dest_addr_ton: Some(1),
                set_dest_addr_npi: Some(1),
                set_priority_flag: Some(3),
                set_validity_period: Some(CompactString::const_new("60")),
                set_esm_class: Some(0x01),
                lock_params: vec!["source_addr".to_owned(), "destination_addr".to_owned()],
                ..Default::default()
            })
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = listener.local_addr().unwrap();
    let hook_cancel = CancellationToken::new();
    let hook_bg = hook_cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { hook_bg.cancelled().await })
            .await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;
    let cid = common::upsert_smpp_connector(&engine, "smsc_i9", smsc.local_addr, |c| {
        c.service_type = CompactString::const_new("ORIG");
        c.source_addr_ton = 2;
        c.source_addr_npi = 1;
        c.priority_flag = 0;
        c.esm_class = 0x03;
    })
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 100,
            filters: vec![],
            url: format!("http://{hook_addr}/mutate"),
            timeout_ms: 2000,
            fail_open: false,
        },
    )
    .await;
    common::upsert_group_and_user(&engine, "g1", "u_i9", "i9_user", "pw", |_| {}).await;
    engine.reload_snapshot().await.unwrap();
    common::wait_connector_bound(&engine, &cid).await;

    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("i9_user"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("+628123456789"),
                content: Some("mutated".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() == 1).await;
    let p = &smsc.captured_pdus()[0];
    assert_eq!(p.source_addr.as_str(), "BRANDX");
    assert_eq!(p.destination_addr.as_str(), "628123456789");
    assert_eq!(p.service_type.as_str(), "CMT");
    assert_eq!(p.source_addr_ton, 5);
    assert_eq!(p.source_addr_npi, 0);
    assert_eq!(p.dest_addr_ton, 1);
    assert_eq!(p.dest_addr_npi, 1);
    assert_eq!(p.priority_flag, 3);
    assert_eq!(p.validity_period.as_str(), "000000010000000R");
    assert_eq!(p.esm_class, 0x01);

    hook_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

// ============================================================================
// Item 10: Session revocation (auth_epoch, smpps.bind, ip_allowlist),
//          unban on re-enable, readiness_check, serialized reload_snapshot
// ============================================================================

#[tokio::test]
async fn reload_revokes_sessions_on_password_bind_ip_changes_unbans_and_readiness_check_works() {
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;
    let mut user =
        common::upsert_group_and_user(&engine, "g1", "u_rev", "rev_user", "pw1", |_| {}).await;
    engine.reload_snapshot().await.unwrap();

    // Readiness check passes while running.
    assert!(engine.readiness_check().await.is_ok());

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;

    // 1. Password rotation (`auth_epoch` bump) kicks active SMPP session.
    let _c1 = common::TestEsmeClient::bind_transceiver(smpps_addr, "rev_user", "pw1").await;
    assert_eq!(engine.smpp_registry.active_bind_count("rev_user"), 1);
    user.password = smsg_core::PasswordHash::hash_argon2("pw2").unwrap();
    user.auth_epoch += 1;
    engine.config_store.upsert_user(&user).await.unwrap();
    engine.reload_snapshot().await.unwrap();
    common::wait_until(Duration::from_secs(3), || {
        engine.smpp_registry.active_bind_count("rev_user") == 0
    })
    .await;

    // 2. `smpps.bind = false` kicks active SMPP session.
    let _c2 = common::TestEsmeClient::bind_transceiver(smpps_addr, "rev_user", "pw2").await;
    assert_eq!(engine.smpp_registry.active_bind_count("rev_user"), 1);
    user.smpps.bind = false;
    engine.config_store.upsert_user(&user).await.unwrap();
    engine.reload_snapshot().await.unwrap();
    common::wait_until(Duration::from_secs(3), || {
        engine.smpp_registry.active_bind_count("rev_user") == 0
    })
    .await;

    // Re-enable bind, connect, then tighten ip_allowlist to exclude 127.0.0.1 -> kicks session.
    user.smpps.bind = true;
    engine.config_store.upsert_user(&user).await.unwrap();
    engine.reload_snapshot().await.unwrap();
    let _c3 = common::TestEsmeClient::bind_transceiver(smpps_addr, "rev_user", "pw2").await;
    assert_eq!(engine.smpp_registry.active_bind_count("rev_user"), 1);
    user.smpps.ip_allowlist = vec!["10.99.0.0/16".parse().unwrap()];
    engine.config_store.upsert_user(&user).await.unwrap();
    engine.reload_snapshot().await.unwrap();
    common::wait_until(Duration::from_secs(3), || {
        engine.smpp_registry.active_bind_count("rev_user") == 0
    })
    .await;

    // 3. Stale local ban cleared when user is enabled on reload_snapshot().
    user.smpps.ip_allowlist.clear();
    engine.smpp_registry.unbind_user("u_rev", true);
    assert!(engine.smpp_registry.is_banned("u_rev"));
    user.enabled = true;
    engine.config_store.upsert_user(&user).await.unwrap();
    engine.reload_snapshot().await.unwrap();
    assert!(
        !engine.smpp_registry.is_banned("u_rev"),
        "reload_snapshot must clear stale local ban for enabled user"
    );

    // 4. Concurrent reload_snapshot() calls serialize cleanly without error.
    let (r1, r2, r3) = tokio::join!(
        engine.reload_snapshot(),
        engine.reload_snapshot(),
        engine.reload_snapshot(),
    );
    assert!(r1.is_ok() && r2.is_ok() && r3.is_ok());

    // 5. Readiness check fails after shutdown().
    smpps_cancel.cancel();
    engine.shutdown().await;
    assert!(engine.readiness_check().await.is_err());
}

// ============================================================================
// H16: DLQ replay re-charges by default, guards ChargeSpec.parts=0 on no-refund
//      crash recovery, returns Charging on insufficient balance, and supports
//      opt-in complimentary replay.
// ============================================================================

#[tokio::test]
async fn dlq_replay_recharges_by_default_and_handles_no_refund_and_insufficient_balance() {
    use smsg_store::QuotaOp;

    // 1. Default `refund_on_permanent_failure = true`: split-billed message dead-letters,
    //    default `replay_dlq` re-charges early + late escrow + SMS, wakes egress, delivers,
    //    and settles cleanly (net total = 1 full message). Insufficient balance returns
    //    `GatewayError::Charging` and leaves the DLQ entry intact.
    {
        let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRinvdstadr).await;
        let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;
        let cid =
            common::upsert_smpp_connector(&engine, "smsc_h16_a", smsc.local_addr, |_| {}).await;
        common::upsert_mt_route(
            &engine,
            &MtRoute {
                order: 0,
                filters: vec![],
                kind: MtRouteKind::Default(cid.clone()),
                rate: Money::from_f64_rounded(1.0),
            },
        )
        .await;
        common::upsert_group_and_user(&engine, "g1", "u_h16_a", "h16_a", "pw", |u| {
            u.mt.quotas.balance = Some(Money::from_f64_rounded(2.0));
            u.mt.quotas.submit_sm_count = Some(5);
            u.mt.quotas.early_decrement_percent = Some(40); // 0.40 early, 0.60 late
        })
        .await;
        engine.reload_snapshot().await.unwrap();
        common::wait_connector_bound(&engine, &cid).await;

        let uid = Uid::new_unchecked("u_h16_a");
        engine
            .submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::const_new("h16_a"),
                    password: Some(CompactString::const_new("pw")),
                    destination_addr: CompactString::const_new("6281110001"),
                    content: Some("dlq me".to_owned()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        common::wait_until(Duration::from_secs(5), || {
            engine.telemetry.dlq_enqueued_total.load(Ordering::Relaxed) >= 1
        })
        .await;
        common::wait_until(Duration::from_secs(5), || {
            let q = engine.ledger.get_quotas(&uid).unwrap();
            q.balance == Some(Money::from_f64_rounded(2.0)) && q.submit_sm_count == Some(5)
        })
        .await;

        let dlq = engine.list_dlq(Some(&cid), 10).await.unwrap();
        assert_eq!(dlq.len(), 1);
        let dlq_id = dlq[0].id.clone();

        // Drain balance below 1.00 -> default replay_dlq must return GatewayError::Charging
        // and leave the DLQ entry untouched.
        engine
            .ledger
            .apply_quota_change(
                &uid,
                QuotaOp::SetBalance(Some(Money::from_f64_rounded(0.5))),
            )
            .await
            .unwrap();
        let err = engine
            .replay_dlq(&dlq_id)
            .await
            .expect_err("insufficient balance must fail replay_dlq");
        assert!(
            matches!(err, GatewayError::Charging(_)),
            "expected GatewayError::Charging, got {err:?}"
        );
        assert_eq!(engine.list_dlq(Some(&cid), 10).await.unwrap().len(), 1);

        // Restore balance to 2.00, flip SMSC to OK, and replay -> re-charges 1.00 & 1 SMS,
        // wakes egress, delivers, and settles cleanly (net = 1.00, sms = 4).
        engine
            .ledger
            .apply_quota_change(
                &uid,
                QuotaOp::SetBalance(Some(Money::from_f64_rounded(2.0))),
            )
            .await
            .unwrap();
        smsc.set_status(CommandStatus::EsmeRok);
        assert!(engine.replay_dlq(&dlq_id).await.expect("billed replay"));
        assert!(engine.list_dlq(Some(&cid), 10).await.unwrap().is_empty());

        common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() >= 2).await;
        common::wait_until(Duration::from_secs(5), || {
            let q = engine.ledger.get_quotas(&uid).unwrap();
            q.balance == Some(Money::from_f64_rounded(1.0)) && q.submit_sm_count == Some(4)
        })
        .await;

        engine.shutdown().await;
        smsc.shutdown();
    }

    // 2. `refund_on_permanent_failure = false`: default `replay_dlq` re-escrows only the
    //    released `late` charge with `ChargeSpec.parts = 0` (`sms_count = 0`), so standalone
    //    WAL crash recovery never deducts an extra `submit_sm_count`.
    {
        let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRinvdstadr).await;
        let cfg = EngineConfig {
            refund_on_permanent_failure: false,
            ..Default::default()
        };
        let (dir, engine) = common::open_test_engine(cfg.clone()).await;
        let cid = common::upsert_smpp_connector(&engine, "smsc_h16_b", smsc.local_addr, |c| {
            c.requeue_delay_secs = 1;
        })
        .await;
        common::upsert_mt_route(
            &engine,
            &MtRoute {
                order: 0,
                filters: vec![],
                kind: MtRouteKind::Default(cid.clone()),
                rate: Money::from_f64_rounded(1.0),
            },
        )
        .await;
        common::upsert_group_and_user(&engine, "g1", "u_h16_b", "h16_b", "pw", |u| {
            u.mt.quotas.balance = Some(Money::from_f64_rounded(2.0));
            u.mt.quotas.submit_sm_count = Some(5);
            u.mt.quotas.early_decrement_percent = Some(40); // 0.40 early, 0.60 late
        })
        .await;
        engine.reload_snapshot().await.unwrap();
        common::wait_connector_bound(&engine, &cid).await;

        let uid = Uid::new_unchecked("u_h16_b");
        engine
            .submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::const_new("h16_b"),
                    password: Some(CompactString::const_new("pw")),
                    destination_addr: CompactString::const_new("6281110002"),
                    content: Some("no refund dlq".to_owned()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        common::wait_until(Duration::from_secs(5), || {
            engine.telemetry.dlq_enqueued_total.load(Ordering::Relaxed) >= 1
        })
        .await;
        common::wait_until(Duration::from_secs(5), || {
            let q = engine.ledger.get_quotas(&uid).unwrap();
            q.balance == Some(Money::from_f64_rounded(1.6)) && q.submit_sm_count == Some(4)
        })
        .await;

        let dlq = engine.list_dlq(Some(&cid), 10).await.unwrap();
        assert_eq!(dlq.len(), 1);
        let dlq_id = dlq[0].id.clone();

        // Disable connector before replay so the replayed entry stays pending (unleased) in WAL
        // while we simulate a crash right after `replay_dlq` before checkpoint.
        let mut conn_cfg = engine
            .config_store
            .get_smpp_connector(&cid)
            .await
            .unwrap()
            .unwrap();
        conn_cfg.enabled = false;
        engine
            .config_store
            .upsert_smpp_connector(&conn_cfg)
            .await
            .unwrap();
        engine.reload_snapshot().await.unwrap();

        assert!(engine.replay_dlq(&dlq_id).await.expect("billed replay"));
        let q_after_replay = engine.ledger.get_quotas(&uid).unwrap();
        assert_eq!(q_after_replay.submit_sm_count, Some(4));

        // Simulate crash before checkpoint & reopen with SMSC now returning EsmeRok.
        smsc.set_status(CommandStatus::EsmeRok);
        drop(engine);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let deadline = Instant::now() + Duration::from_secs(5);
        let reopened = loop {
            match smsg_engine::GatewayEngine::open(dir.path(), cfg.clone()).await {
                Ok(e) => break e,
                Err(e) if e.to_string().contains("Locked") && Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("reopen failed: {e:?}"),
            }
        };

        let q_recovered = reopened.ledger.get_quotas(&uid).unwrap();
        assert_eq!(
            q_recovered.submit_sm_count,
            Some(4),
            "crash recovery after no-refund billed replay must not deduct an extra submit_sm_count"
        );

        // Re-enable connector, wait for bind, and verify replayed entry delivers & settles 0.60.
        conn_cfg.enabled = true;
        reopened
            .config_store
            .upsert_smpp_connector(&conn_cfg)
            .await
            .unwrap();
        reopened.reload_snapshot().await.unwrap();
        common::wait_connector_bound(&reopened, &cid).await;
        common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() >= 2).await;
        common::wait_until(Duration::from_secs(5), || {
            let q = reopened.ledger.get_quotas(&uid).unwrap();
            q.balance == Some(Money::from_f64_rounded(1.0)) && q.submit_sm_count == Some(4)
        })
        .await;

        reopened.shutdown().await;
        smsc.shutdown();
    }
}

#[tokio::test]
async fn dlq_replay_complimentary_skips_charge_settlement_and_refund() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRinvdstadr).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;
    let cid =
        common::upsert_smpp_connector(&engine, "smsc_h16_free", smsc.local_addr, |_| {}).await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(1.0),
        },
    )
    .await;
    common::upsert_group_and_user(&engine, "g1", "u_h16_free", "h16_free", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(1.0));
        u.mt.quotas.submit_sm_count = Some(2);
        u.mt.quotas.early_decrement_percent = Some(40);
    })
    .await;
    engine.reload_snapshot().await.unwrap();
    common::wait_connector_bound(&engine, &cid).await;

    let uid = Uid::new_unchecked("u_h16_free");

    // 1. Submit msg 1 -> dead-letters -> refunded back to balance=1.0, sms=2.
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("h16_free"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("6281110003"),
                content: Some("free replay 1".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    common::wait_until(Duration::from_secs(5), || {
        engine.telemetry.dlq_enqueued_total.load(Ordering::Relaxed) >= 1
    })
    .await;
    common::wait_until(Duration::from_secs(5), || {
        let q = engine.ledger.get_quotas(&uid).unwrap();
        q.balance == Some(Money::from_f64_rounded(1.0)) && q.submit_sm_count == Some(2)
    })
    .await;
    let dlq1 = engine.list_dlq(Some(&cid), 10).await.unwrap();
    assert_eq!(dlq1.len(), 1);
    let dlq_id_1 = dlq1[0].id.clone();

    // Complimentary replay while SMSC still fails -> dead-letters again, must NOT refund
    // (balance stays 1.0, sms stays 2 — zero refund farming).
    assert!(
        engine
            .replay_dlq_with_options(&dlq_id_1, true)
            .await
            .expect("complimentary replay")
    );
    common::wait_until(Duration::from_secs(5), || {
        engine.telemetry.dlq_enqueued_total.load(Ordering::Relaxed) >= 2
    })
    .await;
    let q_after_fail = engine.ledger.get_quotas(&uid).unwrap();
    assert_eq!(q_after_fail.balance, Some(Money::from_f64_rounded(1.0)));
    assert_eq!(q_after_fail.submit_sm_count, Some(2));

    // Complimentary replay with SMSC OK -> delivers cleanly without charging or settling.
    let dlq2 = engine.list_dlq(Some(&cid), 10).await.unwrap();
    assert_eq!(dlq2.len(), 1);
    smsc.set_status(CommandStatus::EsmeRok);
    assert!(
        engine
            .replay_dlq_with_options(&dlq2[0].id, true)
            .await
            .expect("complimentary replay ok")
    );
    assert!(engine.list_dlq(Some(&cid), 10).await.unwrap().is_empty());
    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() >= 3).await;
    // Allow egress settlement to complete and confirm balance/sms untouched.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let q_final = engine.ledger.get_quotas(&uid).unwrap();
    assert_eq!(q_final.balance, Some(Money::from_f64_rounded(1.0)));
    assert_eq!(q_final.submit_sm_count, Some(2));

    // Missing DLQ entry returns Ok(false).
    assert!(!engine.replay_dlq("missing-dlq-id").await.unwrap());

    engine.shutdown().await;
    smsc.shutdown();
}
