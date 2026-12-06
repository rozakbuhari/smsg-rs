mod common;

use compact_str::CompactString;
use smsg_core::{HttpMethod, Money};
use smsg_engine::{CdrConfig, CdrEvent, CdrEventKind, EngineConfig, MtSource, MtSubmitRequest};
use smsg_router::{MtRoute, MtRouteKind};
use smsg_smpp::CommandStatus;
use smsg_store::{CdrAnalyticsFilter, CdrStore, SubmitLogQuery};
use std::time::Duration;

#[tokio::test]
async fn cdr_e2e_submitted_acked_dlr_and_privacy_redaction() {
    let smsc = common::CapturingSmsc::start(CommandStatus::EsmeRok).await;
    // Emit 1 DELIVRD receipt per submitted message that requests DLR.
    smsc.set_duplicate_dlr_count(1);

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let jsonl_path = tmp_dir.path().join("cdr").join("events.jsonl");

    let cfg = EngineConfig {
        allow_private_webhooks: true,
        log_privacy: true,
        cdr: CdrConfig {
            enabled: true,
            store_enabled: true,
            jsonl_path: Some(jsonl_path.clone()),
            nats_subject_prefix: "smsg.cdr".to_owned(),
            retention_days: 30,
            log_body: true,
        },
        ..Default::default()
    };

    let (_dir, engine) = common::open_test_engine(cfg).await;

    common::upsert_group_and_user(&engine, "g1", "u1", "alice", "secret", |u| {
        u.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
        u.mt.quotas.submit_sm_count = Some(100);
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
            rate: Money::from_f64_rounded(0.05),
        },
    )
    .await;

    engine.reload_snapshot().await.expect("reload");
    common::wait_connector_bound(&engine, &cid).await;

    let res = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("alice"),
                password: Some(CompactString::new("secret")),
                source_addr: Some(CompactString::new("ACME")),
                destination_addr: CompactString::new("628123456789"),
                content: Some("OTP 987654".to_owned()),
                dlr: Some(true),
                dlr_url: Some("http://127.0.0.1:1/dlr".to_owned()),
                dlr_level: Some(3),
                dlr_method: Some(HttpMethod::Post),
                client_ref: Some(CompactString::new("camp-e2e-1")),
                source_connector: Some(CompactString::new("v2")),
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt");

    let store = engine.cdr.store().expect("cdr store enabled").clone();

    // Wait until the full lifecycle Submitted -> Acked -> DlrUpdated(DELIVRD) settles.
    common::wait_until(Duration::from_secs(5), || {
        let events = engine.cdr.recent(20);
        events
            .iter()
            .any(|e| e.msg_id == res.msg_id && e.kind == CdrEventKind::DlrUpdated)
    })
    .await;
    engine.cdr.flush().await;

    let row = store
        .get_submit_log(res.msg_id)
        .await
        .expect("get_submit_log")
        .expect("row present");
    assert_eq!(row.status, "DELIVRD");
    assert_eq!(row.status_code.as_deref(), Some("0x00000000"));
    assert_eq!(row.dlr_err.as_deref(), Some("000"));
    assert_eq!(row.client_ref.as_deref(), Some("camp-e2e-1"));
    assert_eq!(row.uid.as_deref(), Some("u1"));
    assert_eq!(row.gid.as_deref(), Some("g1"));
    assert_eq!(row.source_connector, "v2");
    assert_eq!(row.routed_cid.as_deref(), Some("smsc1"));
    assert_eq!(row.trials, 1);
    assert!(row.server_msgid.is_some());
    assert_eq!(row.unit_rate_micros, 50_000);
    assert_eq!(row.total_charge_micros, 50_000);
    // Privacy redaction must NEVER leak plaintext OTP.
    assert_eq!(row.short_message.as_deref(), Some("** 10 byte content **"));

    // Verify JSONL file captured Submitted, Acked, and DlrUpdated without leaking plaintext.
    let raw = std::fs::read_to_string(&jsonl_path).expect("read jsonl");
    assert!(
        !raw.contains("OTP 987654"),
        "plaintext leaked into CDR JSONL"
    );
    let events: Vec<CdrEvent> = raw
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse cdr line"))
        .collect();
    assert!(events.iter().any(|e| e.kind == CdrEventKind::Submitted));
    assert!(events.iter().any(|e| e.kind == CdrEventKind::Acked));
    assert!(events.iter().any(|e| e.kind == CdrEventKind::DlrUpdated));

    // Verify permanent SMSC failure dead-letters and updates submit_log + analytics.
    smsc.set_status(CommandStatus::EsmeRinvdstadr);
    let fail_res = engine
        .submit_mt(
            MtSource::Http,
            MtSubmitRequest {
                username: CompactString::new("alice"),
                password: Some(CompactString::new("secret")),
                source_addr: Some(CompactString::new("ACME")),
                destination_addr: CompactString::new("628000000000"),
                content: Some("Will fail".to_owned()),
                client_ref: Some(CompactString::new("camp-e2e-1")),
                source_connector: Some(CompactString::new("rest")),
                ..Default::default()
            },
        )
        .await
        .expect("submit_mt fail case");

    common::wait_until(Duration::from_secs(5), || {
        engine
            .cdr
            .recent(20)
            .iter()
            .any(|e| e.msg_id == fail_res.msg_id && e.kind == CdrEventKind::DeadLettered)
    })
    .await;
    engine.cdr.flush().await;

    let dead_row = store
        .get_submit_log(fail_res.msg_id)
        .await
        .expect("get dead row")
        .expect("dead row present");
    assert_eq!(dead_row.status, "DEAD_LETTER");
    assert_eq!(dead_row.status_code.as_deref(), Some("0x0000000b"));
    assert_eq!(dead_row.dlr_err.as_deref(), Some("EsmeRinvdstadr"));
    assert_eq!(dead_row.source_connector, "rest");
    assert_eq!(dead_row.trials, 1);

    let summary = store
        .analytics_summary(&CdrAnalyticsFilter {
            client_ref: Some("camp-e2e-1".to_owned()),
            ..Default::default()
        })
        .await
        .expect("summary");
    assert_eq!(summary.total_messages, 2);
    assert_eq!(summary.delivered, 1);
    assert_eq!(summary.sent, 0);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.total_charge_micros, 100_000);

    let page = store
        .query_submit_logs(&SubmitLogQuery {
            client_ref: Some("camp-e2e-1".to_owned()),
            limit: 10,
            offset: 0,
            ..Default::default()
        })
        .await
        .expect("query");
    assert_eq!(page.total, 2);

    engine.shutdown().await;
    smsc.shutdown();
}

#[tokio::test]
async fn cdr_disabled_has_zero_store_and_no_events() {
    let (_dir, engine) = common::open_test_engine(EngineConfig::default()).await;
    assert!(!engine.cdr.is_enabled());
    assert!(!engine.cdr.store_enabled());
    assert!(engine.cdr.store().is_none());
    assert!(engine.cdr.recent(10).is_empty());
    engine.shutdown().await;
}
