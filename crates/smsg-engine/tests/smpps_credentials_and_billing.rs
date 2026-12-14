mod common;

use bytes::Bytes;
use compact_str::CompactString;
use smsg_core::{Money, Uid};
use smsg_engine::{EngineConfig, submit_error_retrial_policy};
use smsg_router::{FilterDef, MtRoute, MtRouteKind};
use smsg_smpp::{CommandStatus, SubmitSm};
use smsg_sms::parse_dlr;
use smsg_store::Ledger;
use std::time::Duration;

fn basic_submit(src: &str, dst: &str, body: &[u8]) -> SubmitSm {
    SubmitSm {
        source_addr: CompactString::new(src),
        destination_addr: CompactString::new(dst),
        short_message: Bytes::copy_from_slice(body),
        ..Default::default()
    }
}

#[tokio::test]
async fn smpps_empty_dest_and_mt_authorizations_do_not_disconnect() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_auth", smsc.local_addr, |_| {}).await;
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

    // 1. User with full permissions for empty dest check.
    common::upsert_group_and_user(&engine, "g1", "u_ok", "esme_ok", "pw", |_| {}).await;
    // 2. smpps_send = false
    common::upsert_group_and_user(&engine, "g1", "u_nosend", "esme_nosend", "pw", |u| {
        u.mt.authorizations.smpps_send = false;
    })
    .await;
    // 3. set_dlr_level = false
    common::upsert_group_and_user(&engine, "g1", "u_nodlr", "esme_nodlr", "pw", |u| {
        u.mt.authorizations.set_dlr_level = false;
    })
    .await;
    // 4. set_source_address = false
    common::upsert_group_and_user(&engine, "g1", "u_nosrc", "esme_nosrc", "pw", |u| {
        u.mt.authorizations.set_source_address = false;
    })
    .await;
    // 5. set_priority = false
    common::upsert_group_and_user(&engine, "g1", "u_noprio", "esme_noprio", "pw", |u| {
        u.mt.authorizations.set_priority = false;
    })
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;

    // Empty destination_addr -> ESME_RINVDSTADR, session stays open.
    let mut c_ok = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_ok", "pw").await;
    let (st, _) = c_ok.submit_sm(basic_submit("SRC", "", b"hello")).await;
    assert_eq!(st, CommandStatus::EsmeRinvdstadr);
    c_ok.assert_alive().await;

    // smpps_send = false -> ESME_RINVSYSID, session stays open.
    let mut c_nosend =
        common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_nosend", "pw").await;
    let (st, _) = c_nosend
        .submit_sm(basic_submit("SRC", "628111", b"hi"))
        .await;
    assert_eq!(st, CommandStatus::EsmeRinvsysid);
    c_nosend.assert_alive().await;

    // set_dlr_level = false with registered_delivery = 1 -> ESME_RINVSYSID, session stays open.
    let mut c_nodlr =
        common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_nodlr", "pw").await;
    let mut pdu = basic_submit("SRC", "628111", b"hi");
    pdu.registered_delivery = 1;
    let (st, _) = c_nodlr.submit_sm(pdu).await;
    assert_eq!(st, CommandStatus::EsmeRinvsysid);
    c_nodlr.assert_alive().await;
    // registered_delivery = 0 succeeds.
    let (st, _) = c_nodlr
        .submit_sm(basic_submit("SRC", "628111", b"ok"))
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    // set_source_address = false with non-empty source_addr -> ESME_RINVSYSID, session stays open.
    let mut c_nosrc =
        common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_nosrc", "pw").await;
    let (st, _) = c_nosrc
        .submit_sm(basic_submit("CUSTOM", "628111", b"hi"))
        .await;
    assert_eq!(st, CommandStatus::EsmeRinvsysid);
    c_nosrc.assert_alive().await;
    // Empty source_addr succeeds.
    let (st, _) = c_nosrc.submit_sm(basic_submit("", "628111", b"ok")).await;
    assert_eq!(st, CommandStatus::EsmeRok);

    // set_priority = false with priority_flag = 2 -> ESME_RINVSYSID, session stays open.
    let mut c_noprio =
        common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_noprio", "pw").await;
    let mut pdu = basic_submit("SRC", "628111", b"hi");
    pdu.priority_flag = 2;
    let (st, _) = c_noprio.submit_sm(pdu).await;
    assert_eq!(st, CommandStatus::EsmeRinvsysid);
    c_noprio.assert_alive().await;
    // priority_flag = 0 succeeds.
    let (st, _) = c_noprio
        .submit_sm(basic_submit("SRC", "628111", b"ok"))
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    smpps_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn smpps_value_filters_and_default_source_address_injection() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_vf", smsc.local_addr, |_| {}).await;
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

    common::upsert_group_and_user(&engine, "g1", "u_vf", "esme_vf", "pw", |u| {
        u.mt.value_filters.destination_address = r"^628\d+$".to_owned();
        u.mt.value_filters.source_address = r"^ACME".to_owned();
        u.mt.value_filters.priority = r"^[0-1]$".to_owned();
        u.mt.value_filters.content = r"^OTP".to_owned();
        u.mt.defaults.source_address = Some(CompactString::const_new("ACME-DEF"));
    })
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut esme = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_vf", "pw").await;

    // 1. destination_address mismatch -> ESME_RINVDSTADR
    let (st, _) = esme
        .submit_sm(basic_submit("ACME", "14155551234", b"OTP 1234"))
        .await;
    assert_eq!(st, CommandStatus::EsmeRinvdstadr);

    // 2. source_address mismatch -> ESME_RINVSRCADR
    let (st, _) = esme
        .submit_sm(basic_submit("OTHER", "628111", b"OTP 1234"))
        .await;
    assert_eq!(st, CommandStatus::EsmeRinvsrcadr);

    // 3. priority mismatch -> ESME_RINVPRTFLG
    let mut bad_prio = basic_submit("ACME", "628111", b"OTP 1234");
    bad_prio.priority_flag = 3;
    let (st, _) = esme.submit_sm(bad_prio).await;
    assert_eq!(st, CommandStatus::EsmeRinvprtflg);

    // 4. content mismatch (ASCII) -> ESME_RSYSERR
    let (st, _) = esme
        .submit_sm(basic_submit("ACME", "628111", b"SPAM hello"))
        .await;
    assert_eq!(st, CommandStatus::EsmeRsyserr);

    // 5. content mismatch with raw binary/UCS-2 non-UTF-8 payload -> ESME_RSYSERR (must not panic!)
    let mut ucs2_bad = basic_submit("ACME", "628111", &[0xFF, 0xFE, 0x00, 0x41, 0x80, 0x99]);
    ucs2_bad.data_coding = 8;
    let (st, _) = esme.submit_sm(ucs2_bad).await;
    assert_eq!(st, CommandStatus::EsmeRsyserr);
    esme.assert_alive().await;

    // 6. Empty source_addr injects default "ACME-DEF" (passes source_address filter & arrives at SMSC).
    let (st, _) = esme
        .submit_sm(basic_submit("", "628111", b"OTP 9999"))
        .await;
    assert_eq!(st, CommandStatus::EsmeRok);

    common::wait_until(Duration::from_secs(3), || !smsc.captured_pdus().is_empty()).await;
    let captured = smsc.captured_pdus();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].source_addr.as_str(), "ACME-DEF");
    assert_eq!(captured[0].destination_addr.as_str(), "628111");

    smpps_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn smpps_multi_bind_shared_throughput_gcra_throttles_without_disconnect() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_tps", smsc.local_addr, |_| {}).await;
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

    common::upsert_group_and_user(&engine, "g1", "u_tps", "esme_tps", "pw", |u| {
        u.mt.quotas.smpps_throughput = Some(2.0); // burst = 2 across ALL binds
        u.smpps.max_bindings = Some(4);
    })
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;
    let mut bind1 = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_tps", "pw").await;
    let mut bind2 = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_tps", "pw").await;

    // Consume burst=2 across two separate binds: 1 on bind1, 1 on bind2.
    let (s1, _) = bind1.submit_sm(basic_submit("S", "628111", b"m1")).await;
    let (s2, _) = bind2.submit_sm(basic_submit("S", "628111", b"m2")).await;
    assert_eq!(s1, CommandStatus::EsmeRok);
    assert_eq!(s2, CommandStatus::EsmeRok);

    // 3rd immediate submit on bind1 MUST hit shared GCRA -> ESME_RTHROTTLED without disconnecting.
    let (s3, _) = bind1.submit_sm(basic_submit("S", "628111", b"m3")).await;
    assert_eq!(s3, CommandStatus::EsmeRthrottled);
    bind1.assert_alive().await;
    bind2.assert_alive().await;

    smpps_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn smpps_two_phase_billing_ok_failure_and_insufficient_quotas() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;

    let cid = common::upsert_smpp_connector(&engine, "smsc_bill", smsc.local_addr, |_| {}).await;

    // Rated route (1.0) for 6281*, unrated route (0.0) as default.
    common::upsert_mt_route(
        &engine,
        &MtRoute {
            order: 10,
            filters: vec![FilterDef::DestinationAddr("^6281".into())],
            kind: MtRouteKind::Static(cid.clone()),
            rate: Money::from_f64_rounded(1.0),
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

    // User A: balance 2.0, early_decrement 10%, sms_count 10 (for success case).
    common::upsert_group_and_user(&engine, "g1", "u_bill_ok", "esme_bill_ok", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(2.0));
        u.mt.quotas.early_decrement_percent = Some(10);
        u.mt.quotas.submit_sm_count = Some(10);
    })
    .await;

    // User B: balance 2.0, early_decrement 10%, sms_count 10 (for upstream failure case).
    common::upsert_group_and_user(&engine, "g1", "u_bill_fail", "esme_bill_fail", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(2.0));
        u.mt.quotas.early_decrement_percent = Some(10);
        u.mt.quotas.submit_sm_count = Some(10);
    })
    .await;

    // User C: insufficient balance (0.5 < 1.0) for rated route, ok for unrated route.
    common::upsert_group_and_user(&engine, "g1", "u_lowbal", "esme_lowbal", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(0.5));
        u.mt.quotas.submit_sm_count = Some(5);
    })
    .await;

    // User D: zero sms_count -> rejected even on unrated route.
    common::upsert_group_and_user(&engine, "g1", "u_nocnt", "esme_nocnt", "pw", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
        u.mt.quotas.submit_sm_count = Some(0);
    })
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    let (smpps_addr, smpps_cancel) = common::start_smpp_server(&engine).await;

    // --- Unrated vs rated & insufficient balance/sms_count ---
    let mut c_low = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_lowbal", "pw").await;
    // Rated route (1.0) with balance 0.5 -> ESME_RSYSERR
    let (st, _) = c_low.submit_sm(basic_submit("S", "628111", b"hi")).await;
    assert_eq!(st, CommandStatus::EsmeRsyserr);
    // Unrated route (0.0) succeeds and decrements sms_count from 5 -> 4
    let (st, _) = c_low.submit_sm(basic_submit("S", "629999", b"hi")).await;
    assert_eq!(st, CommandStatus::EsmeRok);
    let q_low = engine
        .ledger
        .get_quotas(&Uid::new_unchecked("u_lowbal"))
        .unwrap();
    assert_eq!(q_low.balance, Some(Money::from_f64_rounded(0.5)));
    assert_eq!(q_low.submit_sm_count, Some(4));

    let mut c_nocnt =
        common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_nocnt", "pw").await;
    let (st, _) = c_nocnt.submit_sm(basic_submit("S", "629999", b"hi")).await;
    assert_eq!(st, CommandStatus::EsmeRsyserr);

    // --- Phase 1 + Phase 2 OK: balance 2.0 -> 1.0, sms_count 10 -> 9 ---
    let mut c_ok = common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_bill_ok", "pw").await;
    let (st, _) = c_ok.submit_sm(basic_submit("S", "628111", b"ok")).await;
    assert_eq!(st, CommandStatus::EsmeRok);

    let uid_ok = Uid::new_unchecked("u_bill_ok");
    common::wait_until(Duration::from_secs(3), || {
        engine.ledger.get_quotas(&uid_ok).and_then(|q| q.balance)
            == Some(Money::from_f64_rounded(1.0))
    })
    .await;
    let q_ok = engine.ledger.get_quotas(&uid_ok).unwrap();
    assert_eq!(q_ok.balance, Some(Money::from_f64_rounded(1.0)));
    assert_eq!(q_ok.submit_sm_count, Some(9));

    // --- Phase 1 + Phase 2 Upstream Failure: 10% kept (1.9), 90% NOT charged, sms_count=9, NACK UNDELIV ---
    // Verify Jasmin's ESME_RSYSERR retry policy is configured, and inject a permanent failure
    // (ESME_RSUBMITFAIL) so the egress worker dead-letters immediately without a 60s retry sleep.
    assert_eq!(
        submit_error_retrial_policy(CommandStatus::EsmeRsyserr),
        Some((2, 30))
    );
    smsc.set_status(CommandStatus::EsmeRsubmitfail);

    let mut c_fail =
        common::TestEsmeClient::bind_transceiver(smpps_addr, "esme_bill_fail", "pw").await;
    let mut fail_pdu = basic_submit("SENDER", "628122", b"fail me");
    fail_pdu.registered_delivery = 1;
    let (st, msg_id) = c_fail.submit_sm(fail_pdu).await;
    assert_eq!(st, CommandStatus::EsmeRok);
    assert!(!msg_id.is_empty());

    // Bound ESME must receive synthetic NACK deliver_sm with stat:UNDELIV!
    let nack = c_fail.recv_deliver_sm(Duration::from_secs(5)).await;
    assert!(nack.is_delivery_receipt());
    let parsed = parse_dlr(&nack.short_message, None, None, None).expect("parse NACK DLR");
    assert_eq!(parsed.stat.as_str(), "UNDELIV");
    assert_eq!(parsed.id.as_str(), msg_id.as_str());
    assert_eq!(parsed.sub.as_str(), "001");
    assert_eq!(parsed.dlvrd.as_str(), "000");
    assert_eq!(parsed.err.as_str(), "005");

    let uid_fail = Uid::new_unchecked("u_bill_fail");
    let q_fail = engine.ledger.get_quotas(&uid_fail).unwrap();
    // With default `refund_on_permanent_failure = true` (`jookies/jasmin#603`), permanent
    // upstream rejection refunds the upfront 10% early charge, releases the 90% late escrow,
    // and restores `submit_sm_count`.
    assert_eq!(
        q_fail.balance,
        Some(Money::from_f64_rounded(2.0)),
        "10% early charge refunded and 90% late escrow released on permanent upstream failure"
    );
    assert_eq!(q_fail.submit_sm_count, Some(10));

    smpps_cancel.cancel();
    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn smpps_bind_rejections_record_auth_failures_and_trigger_ip_lockout() {
    use smsg_smpp::{BindRequest, SmppServerHandler};
    use smsg_store::ConfigStore as _;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;
    common::upsert_group_and_user(
        &engine,
        "g_enum",
        "u_disabled",
        "esme_disabled",
        "pw",
        |u| {
            u.enabled = false;
        },
    )
    .await;
    common::upsert_group_and_user(&engine, "g_enum", "u_nobind", "esme_nobind", "pw", |u| {
        u.smpps.bind = false;
    })
    .await;
    common::upsert_group_and_user(&engine, "g_enum", "u_ip", "esme_ip", "pw", |u| {
        u.smpps.ip_allowlist = vec!["10.99.0.0/16".parse().unwrap()];
    })
    .await;
    common::upsert_group_and_user(&engine, "g_dis", "u_gdis", "esme_gdis", "pw", |_| {}).await;
    engine
        .config_store
        .upsert_group(&smsg_core::Group {
            gid: smsg_core::Gid::new("g_dis").unwrap(),
            enabled: false,
        })
        .await
        .expect("disable group");
    common::upsert_group_and_user(&engine, "g_enum", "u_banned", "esme_banned", "pw", |_| {}).await;
    engine.reload_snapshot().await.expect("reload");
    engine.smpp_registry.unbind_user("u_banned", true);

    let handler = smsg_engine::EngineSmppServerHandler::new(engine.clone());

    for (sys_id, ip_last_octet) in [
        ("esme_disabled", 11u8),
        ("esme_nobind", 12),
        ("esme_ip", 13),
        ("esme_gdis", 14),
        ("esme_banned", 15),
    ] {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, ip_last_octet));
        let peer_addr = SocketAddr::new(peer_ip, 40000);
        let req = BindRequest {
            system_id: sys_id.into(),
            password: "pw".into(),
            ..Default::default()
        };

        // Default AuthCache quota is 20 failures/sec -> 21 rejected attempts must lock out the IP.
        for _ in 0..25 {
            let res = handler
                .authenticate_bind(&req, smsg_core::BindMode::Transceiver, peer_addr)
                .await;
            assert!(matches!(res, smsg_smpp::BindAuthResult::Rejected(_)));
        }
        assert!(
            engine.auth_cache.is_ip_blocked(peer_ip),
            "repeated SMPP bind rejections for {sys_id} must trigger IP lockout"
        );
    }

    engine.shutdown().await;
}
