mod common;

use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use compact_str::CompactString;
use parking_lot::Mutex;
use smsg_core::{Money, Uid};
use smsg_engine::{
    EngineConfig, InterceptorMode, InterceptorPayload, InterceptorResponse, InterceptorUserQuotas,
    MtSource, MtSubmitRequest,
};
use smsg_router::{FilterDef, InterceptorRule, MtRoute, MtRouteKind};
use smsg_smpp::{CommandStatus, SubmitSm};
use smsg_store::{InterceptorDirection, Ledger};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn mt_interceptor_receives_live_user_quotas_and_parts_count_for_send_and_rate_check() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let captured: Arc<Mutex<Vec<InterceptorPayload>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = captured.clone();

    let app = Router::new().route(
        "/inspect",
        post(move |Json(payload): Json<InterceptorPayload>| {
            let cap = captured_bg.clone();
            async move {
                cap.lock().push(payload);
                Json(InterceptorResponse::default())
            }
        }),
    );

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind mock interceptor");
    let hook_addr = listener.local_addr().expect("local_addr");
    let hook_cancel = CancellationToken::new();
    let cancel_bg = hook_cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                cancel_bg.cancelled().await;
            })
            .await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_q", smsc.local_addr, |_| {}).await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(1.5),
        },
    )
    .await;
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 0,
            filters: vec![],
            url: format!("http://{hook_addr}/inspect"),
            timeout_ms: 2000,
            fail_open: false,
        },
    )
    .await;
    common::upsert_group_and_user(&engine, "g1", "u_quota", "quota_user", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
        u.mt.quotas.submit_sm_count = Some(20);
    })
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    // 1. RateCheck sees initial quotas (10.0 = 10_000_000 micros, 20 sms) and parts_count = 2 for long message.
    let long_body = "A".repeat(200);
    let rate_res = engine
        .check_rate(MtSubmitRequest {
            username: CompactString::const_new("quota_user"),
            password: Some(CompactString::const_new("pw")),
            source_addr: Some(CompactString::const_new("ACME")),
            destination_addr: CompactString::const_new("628123456789"),
            content: Some(long_body.clone()),
            ..Default::default()
        })
        .await
        .expect("check_rate");
    assert_eq!(rate_res.submit_sm_count, 2);

    // 2. Send (2 parts) sees initial quotas and charges 2 * 1.5 = 3.0 -> balance 7.0, sms_count 18.
    let send_res = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("quota_user"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::const_new("ACME")),
                destination_addr: CompactString::const_new("628123456789"),
                content: Some(long_body),
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt long");
    assert_eq!(send_res.parts, 2);

    // 3. Subsequent Send (1 part) sees updated live ledger quotas (7.0 = 7_000_000 micros, 18 sms).
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("quota_user"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::const_new("ACME")),
                destination_addr: CompactString::const_new("628123456789"),
                content: Some("short".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt short");

    let seen = captured.lock().clone();
    assert_eq!(seen.len(), 3);

    assert_eq!(seen[0].mode, InterceptorMode::RateCheck);
    assert_eq!(
        seen[0].user_quotas,
        Some(InterceptorUserQuotas {
            balance_micros: Some(10_000_000),
            submit_sm_count: Some(20),
        })
    );
    assert_eq!(seen[0].parts_count, Some(2));

    assert_eq!(seen[1].mode, InterceptorMode::Send);
    assert_eq!(
        seen[1].user_quotas,
        Some(InterceptorUserQuotas {
            balance_micros: Some(10_000_000),
            submit_sm_count: Some(20),
        })
    );
    assert_eq!(seen[1].parts_count, Some(2));

    assert_eq!(seen[2].mode, InterceptorMode::Send);
    assert_eq!(
        seen[2].user_quotas,
        Some(InterceptorUserQuotas {
            balance_micros: Some(7_000_000),
            submit_sm_count: Some(18),
        })
    );
    assert_eq!(seen[2].parts_count, Some(1));

    hook_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn native_quota_threshold_filter_performs_zero_rtt_spillover_routing() {
    let smsc_primary = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let smsc_spillover = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;

    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let cid_primary =
        common::upsert_smpp_connector(&engine, "smsc_pri", smsc_primary.local_addr, |_| {}).await;
    let cid_spill =
        common::upsert_smpp_connector(&engine, "smsc_spl", smsc_spillover.local_addr, |_| {}).await;

    // Order 100: spillover route when submit_sm_count <= 1.
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 100,
            filters: vec![FilterDef::QuotaThreshold {
                submit_sm_count_lte: Some(1),
                balance_micros_lte: None,
            }],
            kind: MtRouteKind::Static(cid_spill.clone()),
            rate: Money::from_f64_rounded(2.0),
        },
    )
    .await;
    // Order 0: default primary route.
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid_primary.clone()),
            rate: Money::from_f64_rounded(1.0),
        },
    )
    .await;

    common::upsert_group_and_user(&engine, "g1", "u_spill", "spill_user", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
        u.mt.quotas.submit_sm_count = Some(3);
    })
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid_primary).await;
    common::wait_connector_bound(&engine, &cid_spill).await;

    let make_req = |body: &str| MtSubmitRequest {
        username: CompactString::const_new("spill_user"),
        password: Some(CompactString::const_new("pw")),
        source_addr: Some(CompactString::const_new("ACME")),
        destination_addr: CompactString::const_new("628123456789"),
        content: Some(body.to_owned()),
        ..Default::default()
    };

    // With submit_sm_count = 3, /rate sees primary rate 1.0.
    assert_eq!(
        engine.check_rate(make_req("r1")).await.unwrap().unit_rate,
        Money::from_f64_rounded(1.0)
    );

    // Msg 1 (count 3 -> 2) and Msg 2 (count 2 -> 1) go to smsc_primary.
    let r1 = engine
        .submit_mt(MtSource::Http, make_req("m1"))
        .await
        .unwrap();
    assert_eq!(r1.unit_rate, Money::from_f64_rounded(1.0));
    let r2 = engine
        .submit_mt(MtSource::Http, make_req("m2"))
        .await
        .unwrap();
    assert_eq!(r2.unit_rate, Money::from_f64_rounded(1.0));

    // Now live submit_sm_count == 1 (<= 1): /rate sees spillover rate 2.0!
    assert_eq!(
        engine
            .ledger
            .get_quotas(&Uid::new_unchecked("u_spill"))
            .unwrap()
            .submit_sm_count,
        Some(1)
    );
    assert_eq!(
        engine.check_rate(make_req("r2")).await.unwrap().unit_rate,
        Money::from_f64_rounded(2.0)
    );

    // Msg 3 (count 1 -> 0) spills over to smsc_spillover at rate 2.0!
    let r3 = engine
        .submit_mt(MtSource::Http, make_req("m3"))
        .await
        .unwrap();
    assert_eq!(r3.unit_rate, Money::from_f64_rounded(2.0));

    common::wait_until(Duration::from_secs(3), || {
        smsc_primary.captured_pdus().len() == 2 && smsc_spillover.captured_pdus().len() == 1
    })
    .await;

    assert_eq!(smsc_primary.captured_pdus().len(), 2);
    assert_eq!(smsc_spillover.captured_pdus().len(), 1);
    assert_eq!(
        smsc_spillover.captured_pdus()[0].short_message.as_ref(),
        b"m3"
    );

    engine.shutdown().await;
    smsc_primary.shutdown();
    smsc_spillover.shutdown();
}

#[tokio::test]
async fn auto_detect_ton_npi_on_http_respects_opt_in_locks_and_explicit_smpp_values() {
    let smsc_auto = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let smsc_static = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;

    // Mock interceptor that locks source_addr_ton on destination 628777*
    let app = Router::new().route(
        "/lock_src_ton",
        post(|Json(_p): Json<InterceptorPayload>| async {
            Json(InterceptorResponse {
                lock_params: vec!["source_addr_ton".to_owned()],
                ..Default::default()
            })
        }),
    );
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind mock interceptor");
    let hook_addr = listener.local_addr().expect("local_addr");
    let hook_cancel = CancellationToken::new();
    let cancel_bg = hook_cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                cancel_bg.cancelled().await;
            })
            .await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let cid_auto = common::upsert_smpp_connector(&engine, "smsc_auto", smsc_auto.local_addr, |c| {
        c.auto_detect_ton_npi = true;
        c.source_addr_ton = 2;
        c.source_addr_npi = 1;
        c.dest_addr_ton = 1;
        c.dest_addr_npi = 1;
    })
    .await;
    let cid_static =
        common::upsert_smpp_connector(&engine, "smsc_stat", smsc_static.local_addr, |c| {
            c.auto_detect_ton_npi = false;
            c.source_addr_ton = 2;
            c.source_addr_npi = 1;
            c.dest_addr_ton = 1;
            c.dest_addr_npi = 1;
        })
        .await;

    // Route tag "static" -> smsc_static, everything else -> smsc_auto.
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 50,
            filters: vec![FilterDef::Tag(CompactString::const_new("static"))],
            kind: MtRouteKind::Static(cid_static.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid_auto.clone()),
            rate: Money::ZERO,
        },
    )
    .await;
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 100,
            filters: vec![FilterDef::DestinationAddr("^628777".into())],
            url: format!("http://{hook_addr}/lock_src_ton"),
            timeout_ms: 2000,
            fail_open: false,
        },
    )
    .await;

    common::upsert_group_and_user(&engine, "g1", "u_ton", "ton_user", "pw", |_| {}).await;
    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid_auto).await;
    common::wait_connector_bound(&engine, &cid_static).await;

    // 1. auto_detect_ton_npi = false keeps static connector defaults even for alphanumeric sender.
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("ton_user"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::const_new("ACME")),
                destination_addr: CompactString::const_new("9988"),
                content: Some("static".to_owned()),
                tags: smallvec::smallvec![CompactString::const_new("static")],
                ..Default::default()
            },
        )
        .await
        .expect("static submit");

    // 2. auto_detect_ton_npi = true on HTTP: alphanumeric "ACME" -> (5, 0), "+628123456789" -> (1, 1),
    //    stripping leading '+' on the SMPP wire (`jookies/jasmin#357`).
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("ton_user"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::const_new("ACME")),
                destination_addr: CompactString::const_new("+628123456789"),
                content: Some("auto-alpha".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("auto alpha submit");

    // 3. auto_detect_ton_npi = true on HTTP: short code "12345" -> (2, 1), "9988" -> (2, 1).
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("ton_user"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::const_new("12345")),
                destination_addr: CompactString::const_new("9988"),
                content: Some("auto-short".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("auto short submit");

    // 4. auto_detect_ton_npi = true respects PduParamLocks::SOURCE_ADDR_TON (locked at 0 by interceptor).
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("ton_user"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::const_new("Bank123")),
                destination_addr: CompactString::const_new("628777000111"),
                content: Some("auto-locked".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("auto locked submit");

    // 5. SMPP Server ingress with explicit TON/NPI is NEVER overwritten by auto_detect_ton_npi = true.
    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "ton_user", "pw").await;
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ACME"),
            source_addr_ton: 0,
            source_addr_npi: 0,
            destination_addr: CompactString::const_new("628123456789"),
            dest_addr_ton: 2,
            dest_addr_npi: 0,
            short_message: Bytes::from_static(b"smpp-explicit"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    common::wait_until(Duration::from_secs(3), || {
        smsc_static.captured_pdus().len() == 1 && smsc_auto.captured_pdus().len() == 4
    })
    .await;

    let static_pdu = &smsc_static.captured_pdus()[0];
    assert_eq!(static_pdu.source_addr.as_str(), "ACME");
    assert_eq!(static_pdu.source_addr_ton, 2);
    assert_eq!(static_pdu.source_addr_npi, 1);
    assert_eq!(static_pdu.dest_addr_ton, 1);
    assert_eq!(static_pdu.dest_addr_npi, 1);

    let auto_pdus = smsc_auto.captured_pdus();
    let find_by_body = |b: &[u8]| {
        auto_pdus
            .iter()
            .find(|p| p.short_message.as_ref() == b)
            .expect("expected captured PDU")
    };

    let p_alpha = find_by_body(b"auto-alpha");
    assert_eq!(p_alpha.source_addr.as_str(), "ACME");
    assert_eq!(p_alpha.source_addr_ton, 5);
    assert_eq!(p_alpha.source_addr_npi, 0);
    assert_eq!(p_alpha.destination_addr.as_str(), "628123456789");
    assert_eq!(p_alpha.dest_addr_ton, 1);
    assert_eq!(p_alpha.dest_addr_npi, 1);

    let p_short = find_by_body(b"auto-short");
    assert_eq!(p_short.source_addr_ton, 2);
    assert_eq!(p_short.source_addr_npi, 1);
    assert_eq!(p_short.dest_addr_ton, 2);
    assert_eq!(p_short.dest_addr_npi, 1);

    let p_locked = find_by_body(b"auto-locked");
    assert_eq!(
        p_locked.source_addr_ton, 0,
        "locked source_addr_ton must remain 0"
    );
    assert_eq!(p_locked.source_addr_npi, 0);
    assert_eq!(p_locked.dest_addr_ton, 1);
    assert_eq!(p_locked.dest_addr_npi, 1);

    let p_smpp = find_by_body(b"smpp-explicit");
    assert_eq!(
        p_smpp.source_addr_ton, 5,
        "SMPP (0,0) UNKNOWN source TON/NPI applies connector defaults/auto-detect when apply_ton_npi_on_unknown=true"
    );
    assert_eq!(p_smpp.source_addr_npi, 0);
    assert_eq!(
        p_smpp.dest_addr_ton, 2,
        "explicit non-zero SMPP dest_addr_ton must be preserved"
    );
    assert_eq!(p_smpp.dest_addr_npi, 0);

    smpps_cancel.cancel();
    hook_cancel.cancel();
    engine.shutdown().await;
    smsc_auto.shutdown();
    smsc_static.shutdown();
}

#[test]
fn smpp_client_config_legacy_json_without_auto_detect_ton_npi_defaults_false() {
    let cfg = smsg_core::SmppClientConfig::new(
        smsg_core::Cid::new("smpp_01").unwrap(),
        "127.0.0.1",
        2775,
    );
    assert!(!cfg.auto_detect_ton_npi);
    let mut val = serde_json::to_value(&cfg).unwrap();
    val.as_object_mut().unwrap().remove("auto_detect_ton_npi");
    let decoded: smsg_core::SmppClientConfig = serde_json::from_value(val).unwrap();
    assert!(!decoded.auto_detect_ton_npi);
}
