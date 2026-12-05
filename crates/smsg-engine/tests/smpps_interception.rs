mod common;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use compact_str::CompactString;
use smsg_core::{CustomTlv, Money, TlvValueType, Uid};
use smsg_engine::{
    EngineConfig, InterceptorPayload, InterceptorResponse, MtSource, MtSubmitRequest,
};
use smsg_router::{FilterDef, InterceptorRule, MtRoute, MtRouteKind};
use smsg_smpp::{CommandStatus, SubmitSm, find_tlv};
use smsg_store::{InterceptorDirection, Ledger};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

async fn start_mock_interceptor_server() -> (SocketAddr, CancellationToken) {
    let app = Router::new()
        .route(
            "/error500",
            post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        )
        .route(
            "/mutate",
            post(|Json(_payload): Json<InterceptorPayload>| async {
                Json(InterceptorResponse {
                    set_source_addr: Some(CompactString::const_new("MUT-SRC")),
                    set_destination_addr: Some(CompactString::const_new("628999000111")),
                    set_short_message_hex: Some(hex::encode(b"MUTATED BODY")),
                    add_tags: vec![CompactString::const_new("vip")],
                    lock_params: vec!["source_addr_ton".to_owned()],
                    add_custom_tlvs: vec![CustomTlv {
                        tag: 0x1405,
                        value_type: TlvValueType::OctetString,
                        value: Bytes::from_static(b"vip-meta"),
                    }],
                    ..Default::default()
                })
            }),
        )
        .route(
            "/reject",
            post(|Json(_payload): Json<InterceptorPayload>| async {
                Json(InterceptorResponse {
                    action: Some("reject".to_owned()),
                    http_status: Some(403),
                    smpp_status: Some(0x43), // ESME_RINVESMCLASS
                    ..Default::default()
                })
            }),
        )
        .route(
            "/shortcircuit",
            post(|Json(_payload): Json<InterceptorPayload>| async {
                Json(InterceptorResponse {
                    smpp_status: Some(0), // ESME_ROK short-circuit
                    extra_message_id: Some(CompactString::const_new("custom-123")),
                    ..Default::default()
                })
            }),
        );

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind interceptor server");
    let addr = listener.local_addr().expect("local_addr");
    let cancel = CancellationToken::new();
    let c_bg = cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                c_bg.cancelled().await;
            })
            .await;
    });
    (addr, cancel)
}

#[tokio::test]
async fn smpps_interceptor_fail_closed_fail_open_mutate_reject_and_short_circuit() {
    let smsc_default = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let smsc_vip = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (hook_addr, hook_cancel) = start_mock_interceptor_server().await;

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        ..Default::default()
    };
    let (_dir, engine) = common::open_test_engine(cfg).await;

    let cid_def =
        common::upsert_smpp_connector(&engine, "smsc_def", smsc_default.local_addr, |c| {
            c.source_addr_ton = 2; // NATIONAL
        })
        .await;
    let cid_vip = common::upsert_smpp_connector(&engine, "smsc_vip", smsc_vip.local_addr, |c| {
        c.source_addr_ton = 2; // NATIONAL (must NOT overwrite locked source_addr_ton=0)
    })
    .await;

    // VIP route matched by Tag("vip") added by /mutate interceptor.
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 50,
            filters: vec![FilterDef::Tag(CompactString::const_new("vip"))],
            kind: MtRouteKind::Static(cid_vip.clone()),
            rate: Money::from_f64_rounded(1.0),
        },
    )
    .await;
    // Default route for non-VIP traffic.
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid_def.clone()),
            rate: Money::from_f64_rounded(1.0),
        },
    )
    .await;

    // Interceptors routed by destination prefix:
    // 1. 62801* -> /error500 (fail_closed = false fail_open)
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 100,
            filters: vec![FilterDef::DestinationAddr("^62801".into())],
            url: format!("http://{hook_addr}/error500"),
            timeout_ms: 2000,
            fail_open: false,
        },
    )
    .await;
    // 2. 62802* -> /error500 (fail_open = true)
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 90,
            filters: vec![FilterDef::DestinationAddr("^62802".into())],
            url: format!("http://{hook_addr}/error500"),
            timeout_ms: 2000,
            fail_open: true,
        },
    )
    .await;
    // 3. 62803* -> /mutate (mutates fields, adds TLV, locks source_addr_ton, adds tag "vip")
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 80,
            filters: vec![FilterDef::DestinationAddr("^62803".into())],
            url: format!("http://{hook_addr}/mutate"),
            timeout_ms: 2000,
            fail_open: false,
        },
    )
    .await;
    // 4. 62804* -> /reject (smpp_status = 0x43 ESME_RINVESMCLASS)
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 70,
            filters: vec![FilterDef::DestinationAddr("^62804".into())],
            url: format!("http://{hook_addr}/reject"),
            timeout_ms: 2000,
            fail_open: false,
        },
    )
    .await;
    // 5. 62805* -> /shortcircuit (smpp_status = 0 + extra_message_id = "custom-123")
    common::upsert_interceptor(
        &engine,
        InterceptorDirection::Mt,
        &InterceptorRule {
            order: 60,
            filters: vec![FilterDef::DestinationAddr("^62805".into())],
            url: format!("http://{hook_addr}/shortcircuit"),
            timeout_ms: 2000,
            fail_open: false,
        },
    )
    .await;

    common::upsert_group_and_user(&engine, "g1", "u_int", "esme_int", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
        u.mt.quotas.submit_sm_count = Some(10);
    })
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid_def).await;
    common::wait_connector_bound(&engine, &cid_vip).await;

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_int", "pw").await;
    let uid = Uid::new_unchecked("u_int");

    // 1. fail_closed on HTTP 500 -> ESME_RSYSERR, no billing, no routing.
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ORIG"),
            destination_addr: CompactString::const_new("62801001"),
            short_message: Bytes::from_static(b"fail-closed"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRsyserr);
    assert_eq!(
        engine.ledger.get_quotas(&uid).unwrap().balance,
        Some(Money::from_f64_rounded(10.0))
    );

    // 2. fail_open on HTTP 500 -> routes normally to smsc_def, balance 10.0 -> 9.0.
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ORIG"),
            destination_addr: CompactString::const_new("62802001"),
            short_message: Bytes::from_static(b"fail-open"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);
    common::wait_until(Duration::from_secs(3), || {
        smsc_default.captured_pdus().len() == 1
    })
    .await;
    assert_eq!(
        engine.ledger.get_quotas(&uid).unwrap().balance,
        Some(Money::from_f64_rounded(9.0))
    );

    // 3. /mutate via SMPP -> mutates src/dst/body, adds custom TLV 0x1405, adds tag "vip",
    //    locks source_addr_ton (5), routes to smsc_vip via Tag("vip")!
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ORIG"),
            source_addr_ton: 5,
            destination_addr: CompactString::const_new("62803001"),
            short_message: Bytes::from_static(b"orig body"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);
    common::wait_until(Duration::from_secs(3), || {
        smsc_vip.captured_pdus().len() == 1
    })
    .await;
    let vip_pdu = smsc_vip.captured_pdus().pop().unwrap();
    assert_eq!(vip_pdu.source_addr.as_str(), "MUT-SRC");
    assert_eq!(vip_pdu.destination_addr.as_str(), "628999000111");
    assert_eq!(vip_pdu.short_message.as_ref(), b"MUTATED BODY");
    assert_eq!(vip_pdu.source_addr_ton, 5);
    let custom_tlv = find_tlv(&vip_pdu.tlvs, 0x1405).expect("expected custom TLV 0x1405");
    assert_eq!(custom_tlv.value.as_ref(), b"vip-meta");

    // Also prove lock_params("source_addr_ton") blocks connector default (2) when request
    // omits source_addr_ton (leaves locked value 0 intact).
    engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::const_new("esme_int"),
                password: Some(CompactString::const_new("pw")),
                destination_addr: CompactString::const_new("62803002"),
                content: Some("lock check".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("http submit");
    common::wait_until(Duration::from_secs(3), || {
        smsc_vip.captured_pdus().len() == 2
    })
    .await;
    let locked_pdu = &smsc_vip.captured_pdus()[1];
    assert_eq!(
        locked_pdu.source_addr_ton, 0,
        "locked source_addr_ton=0 must NOT be overwritten by connector default 2"
    );

    let bal_before_reject = engine.ledger.get_quotas(&uid).unwrap().balance;
    let cnt_before_reject = engine.ledger.get_quotas(&uid).unwrap().submit_sm_count;

    // 4. /reject with smpp_status = 0x43 (ESME_RINVESMCLASS) -> returned directly, no billing/routing.
    let (st, _) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ORIG"),
            destination_addr: CompactString::const_new("62804001"),
            short_message: Bytes::from_static(b"reject me"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::from_u32(0x43));
    assert_eq!(
        engine.ledger.get_quotas(&uid).unwrap().balance,
        bal_before_reject
    );
    assert_eq!(
        engine.ledger.get_quotas(&uid).unwrap().submit_sm_count,
        cnt_before_reject
    );

    // 5. /shortcircuit with smpp_status = 0 + extra_message_id = "custom-123" -> ESME_ROK + "custom-123",
    //    no routing and no billing!
    let (st, msg_id) = esme
        .submit_sm(SubmitSm {
            source_addr: CompactString::const_new("ORIG"),
            destination_addr: CompactString::const_new("62805001"),
            short_message: Bytes::from_static(b"short circuit"),
            ..Default::default()
        })
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);
    assert_eq!(msg_id.as_str(), "custom-123");
    assert_eq!(
        engine.ledger.get_quotas(&uid).unwrap().balance,
        bal_before_reject
    );
    assert_eq!(
        engine.ledger.get_quotas(&uid).unwrap().submit_sm_count,
        cnt_before_reject
    );

    // Confirm no extra PDUs were routed to either SMSC.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(smsc_default.captured_pdus().len(), 1);
    assert_eq!(smsc_vip.captured_pdus().len(), 2);

    smpps_cancel.cancel();
    hook_cancel.cancel();
    engine.shutdown().await;
    smsc_default.shutdown();
    smsc_vip.shutdown();
}
