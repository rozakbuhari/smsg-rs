mod common;

use axum::Router;
use axum::extract::Form;
use axum::http::StatusCode;
use axum::routing::post;
use bytes::Bytes;
use compact_str::CompactString;
use parking_lot::Mutex;
use smallvec::smallvec;
use smsg_core::{Cid, GatewayError, HttpConnector, HttpMethod, MoConnectorRef, Money, Uid};
use smsg_engine::{EngineConfig, GatewayEngine, MtSource, MtSubmitRequest};
use smsg_router::{FilterDef, MoRoute, MoRouteKind, MtRoute, MtRouteKind};
use smsg_sim::{SmscSimConfig, SmscSimulator, WebhookSink};
use smsg_smpp::{CommandStatus, SmppTime, Tlv, tlv_tag};
use smsg_store::{ConfigStore, Ledger, QuotaOp};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn bug1_dlr_write_before_resp_race() {
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: true,
        dlr_before_resp_prob: 1.0, // ALWAYS send deliver_sm DLR BEFORE submit_sm_resp!
        ..Default::default()
    })
    .await
    .expect("start smsc");

    let sink = WebhookSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("start sink");

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        dlr_retry_delay_secs: 1,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_bug1", smsc.local_addr(), |_| {}).await;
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
    common::upsert_group_and_user(&engine, "g1", "u_bug1", "http_bug1", "pw", |_| {}).await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    let count = 20u64;
    for i in 0..count {
        engine
            .submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::const_new("http_bug1"),
                    password: Some(CompactString::const_new("pw")),
                    source_addr: Some(CompactString::const_new("RACE")),
                    destination_addr: CompactString::from(format!("62811000{i:03}")),
                    content: Some(format!("race-{i}")),
                    dlr: Some(true),
                    dlr_level: Some(2), // Terminal SMSC DLR only
                    dlr_url: Some(format!("{}/dlr", sink.base_url())),
                    dlr_method: Some(HttpMethod::Post),
                    ..Default::default()
                },
            )
            .await
            .expect("submit_mt");
    }

    common::wait_until(Duration::from_secs(5), || {
        sink.stats().unique_dlr_keys >= count
    })
    .await;

    let stats = sink.stats();
    assert_eq!(
        stats.unique_dlr_keys, count,
        "zero lost DLRs under write-before-resp race"
    );
    assert_eq!(stats.total_dlr, count);
    assert_eq!(stats.duplicate_dlr, 0);

    engine.shutdown().await;
    sink.shutdown();
    smsc.shutdown();
}

#[tokio::test]
async fn bug2_multipart_mo_out_of_order_and_sender_isolation() {
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        ..Default::default()
    })
    .await
    .expect("start smsc");

    let sink = WebhookSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("start sink");

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        mo_retry_delay_secs: 1,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_bug2", smsc.local_addr(), |_| {}).await;
    let http_cid = Cid::new("http_mo").unwrap();
    common::upsert_http_connector(
        &engine,
        &HttpConnector {
            cid: http_cid.clone(),
            base_url: format!("{}/mo", sink.base_url()),
            method: HttpMethod::Post,
        },
    )
    .await;

    common::upsert_group_and_user(&engine, "g1", "u_mo", "esme_mo", "pw", |_| {}).await;

    // Shortcode 1001 -> HTTP MO (reassembled)
    common::upsert_mo_route(
        &engine,
        &MoRoute {
            order: 20,
            filters: vec![FilterDef::DestinationAddr("^1001$".into())],
            kind: MoRouteKind::Static(MoConnectorRef::Http(http_cid)),
        },
    )
    .await;
    // Shortcode 1002 -> SMPP Server ESME (raw segments)
    common::upsert_mo_route(
        &engine,
        &MoRoute {
            order: 10,
            filters: vec![FilterDef::DestinationAddr("^1002$".into())],
            kind: MoRouteKind::Static(MoConnectorRef::Smpps(CompactString::const_new("esme_mo"))),
        },
    )
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_mo", "pw").await;

    // Interleaved [3, 1, 2] 3-part MO from TWO different senders with the SAME ref_num=42 to shortcode 1001.
    let sar = |ref_num: u16, total: u8, seq: u8| {
        smallvec![
            Tlv::u16(tlv_tag::SAR_MSG_REF_NUM, ref_num),
            Tlv::u8(tlv_tag::SAR_TOTAL_SEGMENTS, total),
            Tlv::u8(tlv_tag::SAR_SEGMENT_SEQNUM, seq),
        ]
    };

    // Sender A part 3, Sender B part 3, Sender A part 1, Sender B part 1, Sender A part 2, Sender B part 2.
    smsc.send_mo(
        "628111",
        "1001",
        vec![(Bytes::from_static(b"-A3"), 0, sar(42, 3, 3))],
    )
    .await
    .unwrap();
    smsc.send_mo(
        "628222",
        "1001",
        vec![(Bytes::from_static(b"-B3"), 0, sar(42, 3, 3))],
    )
    .await
    .unwrap();
    smsc.send_mo(
        "628111",
        "1001",
        vec![(Bytes::from_static(b"A1"), 0, sar(42, 3, 1))],
    )
    .await
    .unwrap();
    smsc.send_mo(
        "628222",
        "1001",
        vec![(Bytes::from_static(b"B1"), 0, sar(42, 3, 1))],
    )
    .await
    .unwrap();
    smsc.send_mo(
        "628111",
        "1001",
        vec![(Bytes::from_static(b"-A2"), 0, sar(42, 3, 2))],
    )
    .await
    .unwrap();
    smsc.send_mo(
        "628222",
        "1001",
        vec![(Bytes::from_static(b"-B2"), 0, sar(42, 3, 2))],
    )
    .await
    .unwrap();

    common::wait_until(Duration::from_secs(5), || sink.stats().total_mo == 2).await;
    let payloads = sink.stats().mo_payloads;
    assert_eq!(payloads.len(), 2);
    assert!(
        payloads
            .iter()
            .any(|p| p.contains("from=628111") && p.contains("content=A1-A2-A3")),
        "expected cleanly reassembled Sender A MO, got {payloads:?}"
    );
    assert!(
        payloads
            .iter()
            .any(|p| p.contains("from=628222") && p.contains("content=B1-B2-B3")),
        "expected cleanly reassembled Sender B MO, got {payloads:?}"
    );

    // Now send 3-part MO in [3, 1, 2] order to shortcode 1002 -> SMPP Server MUST receive 3 raw segments!
    smsc.send_mo(
        "628333",
        "1002",
        vec![
            (Bytes::from_static(b"SEG3"), 0, sar(77, 3, 3)),
            (Bytes::from_static(b"SEG1"), 0, sar(77, 3, 1)),
            (Bytes::from_static(b"SEG2"), 0, sar(77, 3, 2)),
        ],
    )
    .await
    .unwrap();

    let mut received_segments = Vec::new();
    for _ in 0..3 {
        let d = esme.recv_deliver_sm(Duration::from_secs(5)).await;
        received_segments.push(d.short_message);
    }
    assert_eq!(received_segments.len(), 3);
    assert!(received_segments.contains(&Bytes::from_static(b"SEG1")));
    assert!(received_segments.contains(&Bytes::from_static(b"SEG2")));
    assert!(received_segments.contains(&Bytes::from_static(b"SEG3")));

    smpps_cancel.cancel();
    engine.shutdown().await;
    sink.shutdown();
    smsc.shutdown();
}

#[tokio::test]
async fn bug3_single_owner_dlr_no_duplicates() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    smsc.set_duplicate_dlr_count(3); // Carrier blasts 3 identical terminal DELIVRD receipts!

    let sink = WebhookSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("start sink");

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_bug3", smsc.local_addr, |_| {}).await;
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
    common::upsert_group_and_user(&engine, "g1", "u_bug3", "http_bug3", "pw", |_| {}).await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("http_bug3"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::const_new("DEDUP")),
                destination_addr: CompactString::const_new("628111"),
                content: Some("dedup check".to_owned()),
                dlr: Some(true),
                dlr_level: Some(2),
                dlr_url: Some(format!("{}/dlr", sink.base_url())),
                dlr_method: Some(HttpMethod::Post),
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt");

    common::wait_until(Duration::from_secs(5), || sink.stats().total_dlr >= 1).await;
    // Allow any erroneous duplicate webhooks time to arrive.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let stats = sink.stats();
    assert_eq!(stats.total_dlr, 1, "strictly 1 terminal DLR callback");
    assert_eq!(stats.duplicate_dlr, 0, "duplicate_dlr must be 0");

    engine.shutdown().await;
    sink.shutdown();
    smsc.shutdown();
}

#[tokio::test]
async fn bug4_atomic_quota_wal_recovery() {
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        ..Default::default()
    })
    .await
    .expect("start smsc");

    let dir = tempfile::tempdir().expect("tempdir");
    let uid = Uid::new("u_bug4").unwrap();

    let crash_cfg = EngineConfig {
        submit_not_ready_retry_secs: 1,
        ..Default::default()
    };

    {
        let engine = GatewayEngine::open(dir.path(), crash_cfg.clone())
            .await
            .expect("open engine");
        let cid =
            common::upsert_smpp_connector(&engine, "smsc_bug4", smsc.local_addr(), |_| {}).await;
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
        common::upsert_group_and_user(&engine, "g1", "u_bug4", "http_bug4", "pw", |u| {
            u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
            u.mt.quotas.early_decrement_percent = Some(20);
            u.mt.quotas.submit_sm_count = Some(10);
        })
        .await;
        engine.reload_snapshot().await.expect("reload");
        common::wait_connector_bound(&engine, &cid).await;

        // Admin quota top-up (+5.0 -> balance 15.0, sms_count 10) persisted atomically to SQLite.
        let updated = engine
            .ledger
            .apply_quota_change(&uid, QuotaOp::AdjustBalance(Money::from_f64_rounded(5.0)))
            .await
            .expect("top-up");
        assert_eq!(updated.balance, Some(Money::from_f64_rounded(15.0)));
        assert_eq!(updated.submit_sm_count, Some(10));

        // Charge user for 2 messages (2 * 1.0 = 2.0 -> balance 13.0, sms_count 8),
        // with early+late charges recorded only in the uncheckpointed WAL.
        for i in 0..2 {
            engine
                .submit_mt(
                    MtSource::Http,
                    MtSubmitRequest {
                        username: CompactString::const_new("http_bug4"),
                        password: Some(CompactString::const_new("pw")),
                        destination_addr: CompactString::from(format!("6281110{i}")),
                        content: Some("charge".to_owned()),
                        ..Default::default()
                    },
                )
                .await
                .expect("submit");
        }
        common::wait_until(Duration::from_secs(5), || {
            engine.ledger.get_quotas(&uid).and_then(|q| q.balance)
                == Some(Money::from_f64_rounded(13.0))
        })
        .await;

        // Drop engine WITHOUT calling shutdown() to simulate crash before SQLite checkpoint.
        engine.connectors.shutdown_all().await;
        drop(engine);
        // Allow cancelled background housekeeping task to release fjall file lock.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Reopen from same data_dir and verify exact balance + sms_count with zero drift!
    // Under instrumented/slow runners, wait briefly if the dropped background task has not yet
    // released the fjall file lock.
    let reopen_deadline = std::time::Instant::now() + Duration::from_secs(5);
    let reopened = loop {
        match GatewayEngine::open(dir.path(), crash_cfg.clone()).await {
            Ok(engine) => break engine,
            Err(err)
                if err.to_string().contains("Locked")
                    && std::time::Instant::now() < reopen_deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => panic!("reopen engine: {err:?}"),
        }
    };
    let q = reopened.ledger.get_quotas(&uid).expect("recovered quotas");
    assert_eq!(q.balance, Some(Money::from_f64_rounded(13.0)));
    assert_eq!(q.submit_sm_count, Some(8));

    reopened.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn bug5_over_255_concurrent_multipart_mt() {
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        window: 1024,
        ..Default::default()
    })
    .await
    .expect("start smsc");

    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;
    let cid = common::upsert_smpp_connector(&engine, "smsc_bug5", smsc.local_addr(), |c| {
        c.max_window = 512;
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
    common::upsert_group_and_user(&engine, "g1", "u_bug5", "http_bug5", "pw", |_| {}).await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    // 380 GSM-7 chars -> 3 parts (153 + 153 + 74). 300 concurrent MTs = 900 parts!
    let long_body = "A".repeat(380);
    let mut futs = Vec::with_capacity(300);
    for i in 0..300 {
        let eng = engine.clone();
        let body = long_body.clone();
        futs.push(tokio::spawn(async move {
            eng.submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::const_new("http_bug5"),
                    password: Some(CompactString::const_new("pw")),
                    source_addr: Some(CompactString::const_new("LONG")),
                    destination_addr: CompactString::from(format!("62855{i:06}")),
                    content: Some(body),
                    ..Default::default()
                },
            )
            .await
        }));
    }

    for f in futs {
        let res = f.await.expect("join").expect("submit_mt must succeed");
        assert_eq!(res.parts, 3);
    }

    common::wait_until(Duration::from_secs(15), || {
        smsc.stats().snapshot().submits_ok == 900
    })
    .await;
    assert_eq!(smsc.stats().snapshot().submits_ok, 900);

    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn bug6_sub_1mps_qos_and_multi_day_age() {
    // 1. Verify multi-day relative SMPP validity (> 86400s) uses Duration without 1-day rollover.
    let parsed_2d = SmppTime::parse("000002000000000R").expect("parse 2-day relative time");
    assert_eq!(
        parsed_2d.to_relative_duration(),
        Some(Duration::from_secs(2 * 86_400))
    );

    // 2. Verify sub-1-MPS submit_throughput = 0.5 and validity_period > 86400s end-to-end.
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_bug6", smsc.local_addr, |c| {
        c.submit_throughput = 0.5; // Sub-1-MPS (1 msg per 2s)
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
    common::upsert_group_and_user(&engine, "g1", "u_bug6", "http_bug6", "pw", |_| {}).await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("http_bug6"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("628666"),
                content: Some("multi-day validity".to_owned()),
                validity_period: Some(CompactString::const_new("2880")), // 48 hours (> 86400s)
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt");

    common::wait_until(Duration::from_secs(5), || smsc.captured_pdus().len() == 1).await;
    // HTTP integer minutes ("2880" = 48h = 2 days) must be converted to canonical 16-char SMPP
    // relative time before wire transmission (`jookies/jasmin#623`).
    assert_eq!(
        smsc.captured_pdus()[0].validity_period.as_str(),
        "000002000000000R"
    );

    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn bug7_failover_mo_ack_404_noretry_dlr_connector_field() {
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: true,
        ..Default::default()
    })
    .await
    .expect("start smsc");

    let hits_404 = Arc::new(AtomicU32::new(0));
    let hits_good = Arc::new(AtomicU32::new(0));
    let captured_dlr_params: Arc<Mutex<Vec<HashMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));

    let h404 = hits_404.clone();
    let hgood = hits_good.clone();
    let dlr_cap = captured_dlr_params.clone();

    let app = Router::new()
        .route(
            "/mo_404",
            post(move || {
                let h = h404.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::NOT_FOUND, "not found")
                }
            }),
        )
        .route(
            "/mo_ok",
            post(move || {
                let h = hgood.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "ACK/Jasmin")
                }
            }),
        )
        .route(
            "/dlr_inspect",
            post(move |Form(params): Form<HashMap<String, String>>| {
                let cap = dlr_cap.clone();
                async move {
                    cap.lock().push(params);
                    (StatusCode::OK, "ACK/Jasmin")
                }
            }),
        );

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind");
    let hook_addr = listener.local_addr().unwrap();
    let hook_cancel = CancellationToken::new();
    let hc_bg = hook_cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                hc_bg.cancelled().await;
            })
            .await;
    });

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        mo_max_retries: 3,
        mo_retry_delay_secs: 1,
        dlr_max_retries: 2,
        dlr_retry_delay_secs: 1,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_bug7", smsc.local_addr(), |_| {}).await;
    let http_bad = Cid::new("http_404").unwrap();
    let http_good = Cid::new("http_ok").unwrap();
    common::upsert_http_connector(
        &engine,
        &HttpConnector {
            cid: http_bad.clone(),
            base_url: format!("http://{hook_addr}/mo_404"),
            method: HttpMethod::Post,
        },
    )
    .await;
    common::upsert_http_connector(
        &engine,
        &HttpConnector {
            cid: http_good.clone(),
            base_url: format!("http://{hook_addr}/mo_ok"),
            method: HttpMethod::Post,
        },
    )
    .await;

    common::upsert_mo_route(
        &engine,
        &MoRoute {
            order: 10,
            filters: vec![],
            kind: MoRouteKind::Failover(vec![
                MoConnectorRef::Http(http_bad),
                MoConnectorRef::Http(http_good),
            ]),
        },
    )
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
    common::upsert_group_and_user(&engine, "g1", "u_bug7", "http_bug7", "pw", |_| {}).await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    // Part A: FailoverMO hits /mo_404 ONCE (no retries on 404!) and immediately fails over to /mo_ok.
    smsc.send_mo(
        "628777",
        "9000",
        vec![(Bytes::from_static(b"failover-test"), 0, smallvec![])],
    )
    .await
    .unwrap();

    common::wait_until(Duration::from_secs(5), || {
        hits_good.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(
        hits_404.load(Ordering::SeqCst),
        1,
        "HTTP 404 must NOT be retried"
    );
    assert_eq!(hits_good.load(Ordering::SeqCst), 1);

    // Part B: Level 3 HTTP DLR carries connector == "smsc_bug7" (not smsc_id!) on BOTH Level 1 & Level 2/3.
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("http_bug7"),
                password: Some(CompactString::const_new("pw")),
                source_addr: Some(CompactString::const_new("BUG7")),
                destination_addr: CompactString::const_new("628777001"),
                content: Some("dlr connector field".to_owned()),
                dlr: Some(true),
                dlr_level: Some(3),
                dlr_url: Some(format!("http://{hook_addr}/dlr_inspect")),
                dlr_method: Some(HttpMethod::Post),
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt");

    common::wait_until(Duration::from_secs(5), || {
        captured_dlr_params.lock().len() >= 2
    })
    .await;

    let dlrs = captured_dlr_params.lock().clone();
    let terminal = dlrs
        .iter()
        .find(|m| m.get("message_status").map(String::as_str) == Some("DELIVRD"))
        .expect("expected terminal DELIVRD callback");
    assert_eq!(
        terminal.get("connector").map(String::as_str),
        Some("smsc_bug7"),
        "Level 2/3 HTTP DLR must carry connector = <cid>, not smsc_id"
    );
    assert_ne!(
        terminal.get("connector"),
        terminal.get("id_smsc"),
        "connector field must be cid, distinct from id_smsc"
    );

    hook_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn ssrf_blocks_private_dlr_url_by_default() {
    let smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        ..Default::default()
    })
    .await
    .expect("start smsc");

    // Default EngineConfig has allow_private_webhooks = false.
    let cfg = EngineConfig::default();
    assert!(!cfg.allow_private_webhooks);
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_ssrf", smsc.local_addr(), |_| {}).await;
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
    common::upsert_group_and_user(&engine, "g1", "u_ssrf", "http_ssrf", "pw", |_| {}).await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    for blocked_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:9000/dlr",
    ] {
        let err = engine
            .submit_mt(
                MtSource::Http,
                MtSubmitRequest {
                    username: CompactString::const_new("http_ssrf"),
                    password: Some(CompactString::const_new("pw")),
                    destination_addr: CompactString::const_new("628111"),
                    content: Some("ssrf".to_owned()),
                    dlr: Some(true),
                    dlr_level: Some(2),
                    dlr_url: Some(blocked_url.to_owned()),
                    dlr_method: Some(HttpMethod::Post),
                    ..Default::default()
                },
            )
            .await
            .expect_err(&format!("expected SSRF block for {blocked_url}"));
        assert!(
            matches!(err, GatewayError::Validation(_)),
            "expected Validation error for {blocked_url}, got {err:?}"
        );
    }

    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn crash_recovery_requeues_unacked_and_conserves_balance() {
    use bytes::BytesMut;
    use smsg_smpp::{BindResp, CommandId, Pdu, PduBody, PduHeader, SmppCodec};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::codec::{Decoder, Encoder};

    let dir = tempfile::tempdir().expect("tempdir");
    let uid = Uid::new("u_crash").unwrap();
    let cid = Cid::new("smsc_crash").unwrap();

    // Phase 1: Bind to a black-hole SMSC that accepts BindTransceiver but NEVER acks SubmitSm.
    // All 50 messages are persisted unacked in WAL with 10% early charge, then we drop engine!
    let blackhole_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind blackhole");
    let blackhole_addr = blackhole_listener.local_addr().unwrap();
    let blackhole_cancel = CancellationToken::new();
    let bh_cancel_bg = blackhole_cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = bh_cancel_bg.cancelled() => break,
                res = blackhole_listener.accept() => {
                    let Ok((mut stream, _)) = res else { break };
                    let c = bh_cancel_bg.clone();
                    tokio::spawn(async move {
                        let mut codec = SmppCodec::default();
                        let mut rbuf = BytesMut::with_capacity(4096);
                        let mut wbuf = BytesMut::with_capacity(1024);
                        loop {
                            tokio::select! {
                                _ = c.cancelled() => break,
                                n = stream.read_buf(&mut rbuf) => {
                                    if n.unwrap_or(0) == 0 { break; }
                                    while let Ok(Some(pdu)) = codec.decode(&mut rbuf) {
                                        if pdu.header.command_id == CommandId::BindTransceiver {
                                            wbuf.clear();
                                            let _ = codec.encode(
                                                &Pdu {
                                                    header: PduHeader::new(
                                                        CommandId::BindTransceiverResp,
                                                        CommandStatus::EsmeRok,
                                                        pdu.header.sequence_number,
                                                    ),
                                                    body: PduBody::BindResp(BindResp {
                                                        system_id: CompactString::const_new("blackhole"),
                                                        tlvs: Vec::new(),
                                                    }),
                                                },
                                                &mut wbuf,
                                            );
                                            let _ = stream.write_all(&wbuf).await;
                                        }
                                        // Intentionally drop all SubmitSm without replying!
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    let crash_cfg = EngineConfig {
        submit_not_ready_retry_secs: 1,
        ..Default::default()
    };

    {
        let engine = GatewayEngine::open(dir.path(), crash_cfg.clone())
            .await
            .expect("open engine");
        common::upsert_smpp_connector(&engine, "smsc_crash", blackhole_addr, |c| {
            c.enabled = true;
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
        common::upsert_group_and_user(&engine, "g1", "u_crash", "http_crash", "pw", |u| {
            u.mt.quotas.balance = Some(Money::from_f64_rounded(100.0));
            u.mt.quotas.early_decrement_percent = Some(10);
            u.mt.quotas.submit_sm_count = Some(100);
        })
        .await;
        engine.reload_snapshot().await.expect("reload");
        common::wait_connector_bound(&engine, &cid).await;

        for i in 0..50 {
            engine
                .submit_mt(
                    MtSource::Http,
                    MtSubmitRequest {
                        username: CompactString::const_new("http_crash"),
                        password: Some(CompactString::const_new("pw")),
                        destination_addr: CompactString::from(format!("6289900{i:03}")),
                        content: Some(format!("crash-msg-{i}")),
                        ..Default::default()
                    },
                )
                .await
                .expect("enqueue msg");
        }

        // Simulate crash: stop sockets without calling engine.shutdown() (no SQLite checkpoint!).
        engine.connectors.shutdown_all().await;
        drop(engine);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    blackhole_cancel.cancel();

    // Phase 2: Start a healthy SMSC, reopen GatewayEngine from same data_dir, point connector to it.
    let healthy_smsc = SmscSimulator::start(SmscSimConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        dlr_enabled: false,
        ..Default::default()
    })
    .await
    .expect("start healthy smsc");

    // Under instrumented/slow runners, wait briefly if the dropped background task has not yet
    // released the fjall file lock.
    let reopen_deadline = std::time::Instant::now() + Duration::from_secs(5);
    let reopened = loop {
        match GatewayEngine::open(dir.path(), crash_cfg.clone()).await {
            Ok(engine) => break engine,
            Err(err)
                if err.to_string().contains("Locked")
                    && std::time::Instant::now() < reopen_deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => panic!("reopen engine: {err:?}"),
        }
    };

    // Update connector endpoint to the healthy SMSC and reload.
    let mut conn_cfg = reopened
        .config_store
        .get_smpp_connector(&cid)
        .await
        .expect("get conn")
        .expect("conn exists");
    conn_cfg.host = healthy_smsc.local_addr().ip().to_string();
    conn_cfg.port = healthy_smsc.local_addr().port();
    reopened
        .config_store
        .upsert_smpp_connector(&conn_cfg)
        .await
        .expect("update conn");
    reopened.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&reopened, &cid).await;

    // All 50 unacked WAL messages MUST be re-queued and delivered to healthy_smsc!
    common::wait_until(Duration::from_secs(10), || {
        healthy_smsc.stats().snapshot().submits_ok == 50
    })
    .await;
    assert_eq!(healthy_smsc.stats().snapshot().submits_ok, 50);

    // Verify exact balance conservation: 100.0 - (50 * 1.0) = 50.0, sms_count = 50!
    common::wait_until(Duration::from_secs(5), || {
        reopened.ledger.get_quotas(&uid).and_then(|q| q.balance)
            == Some(Money::from_f64_rounded(50.0))
    })
    .await;
    let q = reopened.ledger.get_quotas(&uid).unwrap();
    assert_eq!(q.balance, Some(Money::from_f64_rounded(50.0)));
    assert_eq!(q.submit_sm_count, Some(50));

    reopened.shutdown().await;
    healthy_smsc.shutdown();
}
