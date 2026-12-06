use crate::standalone::config::open_sqlite_pool;
use crate::{
    BillingEvent, CdrAnalyticsFilter, CdrStore, ChargeSpec, ConfigStore, DlrConfig, DlrKey,
    DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore, EgressDisposition, EgressOutcome,
    FastCharge, FilterRecord, IngressEnvelope, InterceptorDirection, InterceptorRecord, Ledger,
    MessageLog, MoRouteRecord, MtPart, MtRouteRecord, PartitionKey, QuotaOp, StandaloneCdrStore,
    StandaloneConfigStore, StandaloneDlrStore, StandaloneLedger, StandaloneMessageLog,
    SubmitLogQuery, SubmitLogStatusUpdate, SubmitLogUpsert, WalConfig,
};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use compact_str::CompactString;
use smallvec::smallvec;
use smsg_core::{
    Cid, DlrLevel, Fid, Gid, Group, HttpConnector, HttpMethod, Money, MtQuotas, PasswordHash,
    SmppClientConfig, Uid, User,
};
use std::time::Duration;
use tempfile::tempdir;
use uuid::Uuid;

fn sample_part(cid: &str, priority: u8, parent: Uuid, part_no: u8) -> MtPart {
    MtPart {
        parent_msg_id: parent,
        part_no,
        total_parts: 1,
        cid: Cid::new(cid).unwrap(),
        priority,
        source_addr: CompactString::new("SENDER"),
        destination_addr: CompactString::new("6281234567890"),
        short_message: Bytes::from_static(b"hello world"),
        data_coding: 0,
        esm_class: 0x03,
        registered_delivery: 1,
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
        custom_tlvs: smallvec![],
        sar_ref: None,
        created_at: Utc::now(),
        expires_at: None,
        traceparent: None,
        client_ref: None,
        uid: None,
        gid: None,
        source_connector: None,
        unit_rate_micros: 0,
        total_charge_micros: 0,
        tags: smallvec![],
    }
}

fn sample_envelope(cid: &str, priority: u8) -> IngressEnvelope {
    let parent = Uuid::now_v7();
    IngressEnvelope {
        parent_msg_id: parent,
        parts: smallvec![sample_part(cid, priority, parent, 1)],
        charge: None,
        dlr_origin: None,
    }
}

fn sample_receipt(id: &str, stat: &str, is_final: bool) -> DlrReceiptRecord {
    DlrReceiptRecord {
        id_smsc: CompactString::new(id),
        sub: CompactString::new("001"),
        dlvrd: CompactString::new(if is_final { "001" } else { "000" }),
        submit_date: CompactString::new("2612051200"),
        done_date: CompactString::new("2612051201"),
        stat: CompactString::new(stat),
        err: CompactString::new("000"),
        text: CompactString::new("hello"),
        is_final,
    }
}

fn sample_dlr_origin(cid: &str) -> DlrOrigin {
    DlrOrigin::Http {
        url: "https://example.test/dlr".into(),
        method: HttpMethod::Post,
        level: DlrLevel::All,
        connector: Cid::new(cid).unwrap(),
        traceparent: None,
    }
}

#[tokio::test]
async fn rotating_wal_drops_completed_segments_without_tombstones() {
    let dir = tempdir().unwrap();
    let cfg = WalConfig {
        segment_max_entries: 4,
        ..WalConfig::default()
    };
    let (log, report) = StandaloneMessageLog::open(dir.path(), cfg, 0).unwrap();
    assert_eq!(report.recovered_pending, 0);
    assert_eq!(log.active_segment_count(), 1);

    let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);

    // Append 10 messages so the WAL rotates across multiple segments.
    for _ in 0..10 {
        log.append_ingress(sample_envelope("smpp_01", 0))
            .await
            .unwrap();
    }
    assert!(
        log.active_segment_count() >= 3,
        "expected >= 3 segments before acking, got {}",
        log.active_segment_count()
    );
    assert_eq!(log.pending_count(&key), 10);

    // Lease and Ack all 10 messages.
    let leased = log.lease(&key, 10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(leased.len(), 10);
    for item in leased {
        log.settle_egress(EgressDisposition {
            record_id: item.record_id,
            parent_msg_id: item.part.parent_msg_id,
            part_no: item.part.part_no,
            outcome: EgressOutcome::Ack {
                smsc_msg_id: Some(CompactString::new("12345")),
                status: 0,
            },
            settle_late_bill: None,
        })
        .await
        .unwrap();
    }

    // All sealed segments with 0 live entries should have been dropped in O(1).
    assert_eq!(log.pending_count(&key), 0);
    assert_eq!(
        log.active_segment_count(),
        1,
        "only the active segment should remain after all earlier segments drain"
    );

    log.shutdown().await.unwrap();
}

#[tokio::test]
async fn wal_crash_recovery_restores_pending_retries_and_uncheckpointed_billing() {
    let dir = tempdir().unwrap();
    let cfg = WalConfig {
        segment_max_entries: 50,
        ..WalConfig::default()
    };
    let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 1);
    let uid = Uid::new("u1").unwrap();

    let acked_parent;
    let pending_parent;
    let retry_parent;

    {
        let (log, _) = StandaloneMessageLog::open(dir.path(), cfg.clone(), 0).unwrap();

        let env_ack = sample_envelope("smpp_01", 1);
        acked_parent = env_ack.parent_msg_id;
        log.append_ingress(env_ack).await.unwrap();

        let env_pending = sample_envelope("smpp_01", 1);
        pending_parent = env_pending.parent_msg_id;
        log.append_ingress(env_pending).await.unwrap();

        let env_retry = sample_envelope("smpp_01", 1);
        retry_parent = env_retry.parent_msg_id;
        log.append_ingress(env_retry).await.unwrap();

        let leased = log.lease(&key, 3, Duration::from_secs(30)).await.unwrap();
        assert_eq!(leased.len(), 3);

        // Ack the first with a late-bill settlement.
        log.settle_egress(EgressDisposition {
            record_id: leased[0].record_id,
            parent_msg_id: leased[0].part.parent_msg_id,
            part_no: leased[0].part.part_no,
            outcome: EgressOutcome::Ack {
                smsc_msg_id: Some(CompactString::new("abc")),
                status: 0,
            },
            settle_late_bill: Some((uid.clone(), Money::from_micros(750_000))),
        })
        .await
        .unwrap();

        // Leave leased[1] in-flight (simulating crash mid-flight -> should recover as pending).

        // Schedule leased[2] for retry in 150ms.
        log.settle_egress(EgressDisposition {
            record_id: leased[2].record_id,
            parent_msg_id: leased[2].part.parent_msg_id,
            part_no: leased[2].part.part_no,
            outcome: EgressOutcome::RetryAt {
                due: Utc::now() + ChronoDuration::milliseconds(150),
                reason: CompactString::new("throttled"),
            },
            settle_late_bill: None,
        })
        .await
        .unwrap();

        log.shutdown().await.unwrap();
    }

    // Reopen from disk with checkpoint_wal_seq = 0.
    let (log2, report) = StandaloneMessageLog::open(dir.path(), cfg, 0).unwrap();
    assert_eq!(report.recovered_pending, 1);
    assert_eq!(report.recovered_retries, 1);
    assert_eq!(report.uncheckpointed_billing.len(), 1);
    assert_eq!(report.uncheckpointed_billing[0].parent_msg_id, acked_parent);
    assert_eq!(
        report.uncheckpointed_billing[0].amount,
        Money::from_micros(750_000)
    );

    // Pending item is immediately leasable.
    let leased_now = log2.lease(&key, 10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(leased_now.len(), 1);
    assert_eq!(leased_now[0].part.parent_msg_id, pending_parent);

    // Retry item is promoted after its due time (~150ms).
    tokio::time::sleep(Duration::from_millis(220)).await;
    let leased_retry = log2.lease(&key, 10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(leased_retry.len(), 1);
    assert_eq!(leased_retry[0].part.parent_msg_id, retry_parent);
    assert_eq!(leased_retry[0].attempts, 1);

    log2.shutdown().await.unwrap();
}

#[tokio::test]
async fn lease_expiry_and_extend_lease_requeue_correctly() {
    let dir = tempdir().unwrap();
    let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
    let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);

    log.append_ingress(sample_envelope("smpp_01", 0))
        .await
        .unwrap();

    let leased = log.lease(&key, 1, Duration::from_millis(80)).await.unwrap();
    assert_eq!(leased.len(), 1);
    assert_eq!(log.pending_count(&key), 0);

    // Extend lease to 250ms; after 110ms it should still be in-flight.
    assert!(
        log.extend_lease(leased[0].record_id, Duration::from_millis(250))
            .await
            .unwrap()
    );
    tokio::time::sleep(Duration::from_millis(110)).await;
    assert_eq!(log.pending_count(&key), 0);

    // After the extended TTL elapses, it should be automatically re-enqueued.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(log.pending_count(&key), 1);

    log.shutdown().await.unwrap();
}

#[tokio::test]
async fn dlr_out_of_order_and_duplicate_terminal_suppression() {
    let dir = tempdir().unwrap();
    let store = StandaloneDlrStore::open(dir.path(), DlrConfig::default()).unwrap();

    let cid = Cid::new("smpp_01").unwrap();
    let key = DlrKey::new(cid.clone(), "MSG-1001");
    let msg_id = Uuid::now_v7();
    let reg = DlrRegistration {
        parent_msg_id: msg_id,
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 3600,
        cdr_meta: None,
    };

    // 1. Out-of-order: carrier `deliver_sm` arrives BEFORE `submit_sm_resp`.
    let early = store
        .on_receipt(key.clone(), sample_receipt("MSG-1001", "DELIVRD", true))
        .await
        .unwrap();
    assert!(early.is_none());

    // 2. `submit_sm_resp` arrives -> correlates and returns the buffered early receipt,
    //    writing the 1-byte `Dispatched` sentinel.
    let correlated = store
        .on_submit_resp(key.clone(), reg.clone())
        .await
        .unwrap();
    assert_eq!(correlated.len(), 1);
    assert_eq!(correlated[0].stat, "DELIVRD");
    assert!(correlated[0].is_final);

    // 3. Duplicate carrier `deliver_sm` arrives after terminal DLR -> MUST return None
    //    and MUST NOT resurrect into EarlyReceipts!
    let dup = store
        .on_receipt(key.clone(), sample_receipt("MSG-1001", "DELIVRD", true))
        .await
        .unwrap();
    assert!(dup.is_none());

    // Re-calling on_submit_resp also sees Dispatched and returns empty (proving no resurrection).
    let after_dup = store.on_submit_resp(key.clone(), reg).await.unwrap();
    assert!(after_dup.is_empty());

    // 4. In-order intermediate + final + duplicate suppression.
    let key2 = DlrKey::new(cid, "MSG-2002");
    let reg2 = DlrRegistration {
        parent_msg_id: Uuid::now_v7(),
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 3600,
        cdr_meta: None,
    };
    assert!(
        store
            .on_submit_resp(key2.clone(), reg2.clone())
            .await
            .unwrap()
            .is_empty()
    );
    let mid = store
        .on_receipt(key2.clone(), sample_receipt("MSG-2002", "ACCEPTD", false))
        .await
        .unwrap();
    assert_eq!(
        mid.as_ref().map(|r| r.parent_msg_id),
        Some(reg2.parent_msg_id)
    );

    let fin = store
        .on_receipt(key2.clone(), sample_receipt("MSG-2002", "DELIVRD", true))
        .await
        .unwrap();
    assert_eq!(
        fin.as_ref().map(|r| r.parent_msg_id),
        Some(reg2.parent_msg_id)
    );

    let dup2 = store
        .on_receipt(key2.clone(), sample_receipt("MSG-2002", "DELIVRD", true))
        .await
        .unwrap();
    assert!(dup2.is_none());

    // 5. Pending msg registration & take.
    let pending_id = Uuid::now_v7();
    store
        .register_pending_msg(pending_id, sample_dlr_origin("smpp_01"), 60)
        .await
        .unwrap();
    assert!(store.take_pending_msg(pending_id).await.unwrap().is_some());
    assert!(store.take_pending_msg(pending_id).await.unwrap().is_none());

    // 6. Hourly eviction drops old buckets in O(1).
    let old_key = DlrKey::new(Cid::new("smpp_01").unwrap(), "OLD-1");
    store.on_submit_resp_at_hour(old_key, reg2, 100).unwrap();
    assert!(store.active_hour_keyspace_count() >= 2);
    let evicted = store.evict_hours_before(200).unwrap();
    assert_eq!(evicted, 1);
}

#[tokio::test]
async fn ledger_charge_abort_idempotent_settle_and_sqlite_checkpoint() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("gateway.db");
    let uid = Uid::new("alice").unwrap();

    let parent_msg = Uuid::now_v7();

    {
        let ledger = StandaloneLedger::open(&db_path).await.unwrap();
        ledger
            .ensure_user(
                &uid,
                &MtQuotas {
                    balance: Some(Money::from_micros(5_000_000)), // 5.0
                    early_decrement_percent: Some(20),
                    submit_sm_count: Some(2),
                    http_throughput: Some(100.0),
                    smpps_throughput: None,
                },
            )
            .await
            .unwrap();

        // 1. Fast charge succeeds and deducts early_charge + sms_count.
        let spec = ChargeSpec {
            required_balance: Money::from_micros(1_000_000),
            early_charge: Money::from_micros(200_000),
            late_charge: Money::from_micros(800_000),
            sms_count: 1,
            parts: 1,
        };
        let res = match ledger.try_charge_fast(&uid, &spec) {
            FastCharge::Reserved(r) => r,
            other => panic!("expected Reserved, got {other:?}"),
        };
        let q = ledger.get_quotas(&uid).unwrap();
        assert_eq!(q.balance, Some(Money::from_micros(4_800_000)));
        assert_eq!(q.submit_sm_count, Some(1));

        // 2. Abort charge rolls back both balance and sms_count cleanly.
        ledger.abort_charge(res).await.unwrap();
        let q = ledger.get_quotas(&uid).unwrap();
        assert_eq!(q.balance, Some(Money::from_micros(5_000_000)));
        assert_eq!(q.submit_sm_count, Some(2));

        // 3. Atomic rollback when balance passes but sms_count is insufficient.
        let too_many_sms = ChargeSpec {
            required_balance: Money::from_micros(1_000_000),
            early_charge: Money::from_micros(500_000),
            late_charge: Money::ZERO,
            sms_count: 5,
            parts: 5,
        };
        assert!(matches!(
            ledger.try_charge_fast(&uid, &too_many_sms),
            FastCharge::Denied(_)
        ));
        // Balance must remain untouched!
        assert_eq!(
            ledger.get_quotas(&uid).unwrap().balance,
            Some(Money::from_micros(5_000_000))
        );

        // 4. Idempotent late settlement on (parent_msg_id, part_no).
        let ev = BillingEvent {
            parent_msg_id: parent_msg,
            part_no: 1,
            uid: uid.clone(),
            amount: Money::from_micros(800_000),
        };
        assert!(ledger.settle(ev.clone()).await.unwrap());
        assert!(!ledger.settle(ev).await.unwrap());
        assert_eq!(
            ledger.get_quotas(&uid).unwrap().balance,
            Some(Money::from_micros(4_200_000))
        );

        // 5. apply_quota_change persists immediately and updates atomics.
        let updated = ledger
            .apply_quota_change(&uid, QuotaOp::AdjustBalance(Money::from_micros(300_000)))
            .await
            .unwrap();
        assert_eq!(updated.balance, Some(Money::from_micros(4_500_000)));

        // 6. Checkpoint to SQLite with wal_seq = 42.
        ledger.checkpoint_to_sqlite(42).await.unwrap();
    }

    // Reopen from SQLite and verify checkpointed state + WAL replay.
    let ledger2 = StandaloneLedger::open(&db_path).await.unwrap();
    assert_eq!(ledger2.checkpoint_wal_seq(), 42);
    let q2 = ledger2.get_quotas(&uid).unwrap();
    assert_eq!(q2.balance, Some(Money::from_micros(4_500_000)));
    assert_eq!(q2.submit_sm_count, Some(2));
    assert_eq!(q2.early_decrement_percent, Some(20));

    // Replaying an uncheckpointed billing event after restart applies once.
    let replay_ev = BillingEvent {
        parent_msg_id: Uuid::now_v7(),
        part_no: 1,
        uid: uid.clone(),
        amount: Money::from_micros(500_000),
    };
    let applied = ledger2
        .replay_billing_events(&[replay_ev.clone(), replay_ev])
        .await
        .unwrap();
    assert_eq!(applied, 1);
    assert_eq!(
        ledger2.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(4_000_000))
    );
}

#[tokio::test]
async fn config_store_crud_and_cascade_group_delete() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("config.db");
    let pool = open_sqlite_pool(&db_path).await.unwrap();
    let cfg = StandaloneConfigStore::from_pool(pool).await.unwrap();

    // Groups + Users + cascade delete.
    let gid = Gid::new("grp1").unwrap();
    cfg.upsert_group(&Group::new(gid.clone())).await.unwrap();
    assert_eq!(cfg.list_groups().await.unwrap().len(), 1);

    let uid = Uid::new("u1").unwrap();
    let user = User::new(
        uid.clone(),
        gid.clone(),
        "alice",
        PasswordHash::from_legacy_md5_plain("secret"),
    );
    cfg.upsert_user(&user).await.unwrap();
    assert_eq!(
        cfg.get_user_by_username("alice")
            .await
            .unwrap()
            .unwrap()
            .uid,
        uid
    );

    // Deleting the group cascade-deletes its member users in one transaction.
    assert!(cfg.delete_group(&gid).await.unwrap());
    assert!(cfg.get_group(&gid).await.unwrap().is_none());
    assert!(cfg.get_user(&uid).await.unwrap().is_none());

    // SMPP & HTTP connectors.
    let smpp_cid = Cid::new("smpp_01").unwrap();
    let smpp_cfg = SmppClientConfig::new(smpp_cid.clone(), "127.0.0.1", 2775);
    cfg.upsert_smpp_connector(&smpp_cfg).await.unwrap();
    assert_eq!(
        cfg.get_smpp_connector(&smpp_cid)
            .await
            .unwrap()
            .unwrap()
            .port,
        2775
    );

    let http_cid = Cid::new("http_01").unwrap();
    let http_cfg = HttpConnector {
        cid: http_cid.clone(),
        base_url: "https://hook.test/mo".into(),
        method: HttpMethod::Post,
    };
    cfg.upsert_http_connector(&http_cfg).await.unwrap();
    assert_eq!(cfg.list_http_connectors().await.unwrap().len(), 1);

    // Generic JSON records: filters, MT/MO routes, MT/MO interceptors.
    let fid = Fid::new("f1").unwrap();
    cfg.upsert_filter(&FilterRecord {
        fid: fid.clone(),
        kind: CompactString::new("DestinationAddrFilter"),
        payload_json: r#"{"pattern":"^62"}"#.into(),
    })
    .await
    .unwrap();
    assert_eq!(cfg.list_filters().await.unwrap().len(), 1);

    cfg.upsert_mt_route(&MtRouteRecord {
        order: 10,
        kind: CompactString::new("StaticMTRoute"),
        payload_json: r#"{"cid":"smpp_01","rate":0.02}"#.into(),
    })
    .await
    .unwrap();
    assert_eq!(cfg.list_mt_routes().await.unwrap().len(), 1);

    let weighted_payload = r#"{"order":20,"filters":[],"kind":{"Weighted":[{"connector":"smpp_01","weight":70},{"connector":"smpp_02","weight":30}]},"rate":10000}"#;
    cfg.upsert_mt_route(&MtRouteRecord {
        order: 20,
        kind: CompactString::new("mt_route"),
        payload_json: weighted_payload.into(),
    })
    .await
    .unwrap();
    let mt_routes = cfg.list_mt_routes().await.unwrap();
    assert_eq!(mt_routes.len(), 2);
    assert!(
        mt_routes
            .iter()
            .any(|r| r.order == 20 && r.payload_json == weighted_payload)
    );
    assert!(cfg.delete_mt_route(20).await.unwrap());
    assert_eq!(cfg.list_mt_routes().await.unwrap().len(), 1);

    cfg.upsert_mo_route(&MoRouteRecord {
        order: 10,
        kind: CompactString::new("StaticMORoute"),
        payload_json: r#"{"connector":"http_01"}"#.into(),
    })
    .await
    .unwrap();
    assert_eq!(cfg.list_mo_routes().await.unwrap().len(), 1);

    cfg.upsert_interceptor(&InterceptorRecord {
        order: 1,
        direction: InterceptorDirection::Mt,
        kind: CompactString::new("StaticMTInterceptor"),
        payload_json: r#"{"script":"tag.lua"}"#.into(),
    })
    .await
    .unwrap();
    assert_eq!(
        cfg.list_interceptors(InterceptorDirection::Mt)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        cfg.list_interceptors(InterceptorDirection::Mo)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn standalone_dlq_list_filter_replay_and_purge() {
    use crate::ChargeToken;

    let dir = tempdir().unwrap();
    let cid1 = Cid::new("smpp_01").unwrap();
    let cid2 = Cid::new("smpp_02").unwrap();
    let key1 = PartitionKey::new(cid1.clone(), 0);
    let key2 = PartitionKey::new(cid2.clone(), 0);

    let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();

    // Enqueue two messages on smpp_01 and one on smpp_02.
    let parent1 = Uuid::now_v7();
    let env1 = IngressEnvelope {
        parent_msg_id: parent1,
        parts: smallvec![sample_part("smpp_01", 0, parent1, 1)],
        charge: Some(ChargeToken {
            uid: Uid::new("u1").unwrap(),
            lease_id: Uuid::now_v7(),
            lease_seq: 1,
            early: Money::from_micros(10_000),
            late: Money::ZERO,
            parts: 1,
        }),
        dlr_origin: Some(sample_dlr_origin("smpp_01")),
    };
    let parent2 = Uuid::now_v7();
    let env2 = IngressEnvelope {
        parent_msg_id: parent2,
        parts: smallvec![sample_part("smpp_01", 0, parent2, 1)],
        charge: None,
        dlr_origin: None,
    };
    let parent3 = Uuid::now_v7();
    let env3 = IngressEnvelope {
        parent_msg_id: parent3,
        parts: smallvec![sample_part("smpp_02", 0, parent3, 1)],
        charge: None,
        dlr_origin: None,
    };

    log.append_ingress(env1).await.unwrap();
    log.append_ingress(env2).await.unwrap();
    log.append_ingress(env3).await.unwrap();

    // Lease and dead-letter all three.
    let leased1 = log.lease(&key1, 10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(leased1.len(), 2);
    for (idx, item) in leased1.into_iter().enumerate() {
        log.settle_egress(EgressDisposition {
            record_id: item.record_id,
            parent_msg_id: item.part.parent_msg_id,
            part_no: item.part.part_no,
            outcome: EgressOutcome::DeadLetter {
                reason: CompactString::from(format!("ESME_RINVNUM_{idx}")),
            },
            settle_late_bill: None,
        })
        .await
        .unwrap();
    }

    let leased2 = log.lease(&key2, 10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(leased2.len(), 1);
    let item3 = &leased2[0];
    log.settle_egress(EgressDisposition {
        record_id: item3.record_id,
        parent_msg_id: item3.part.parent_msg_id,
        part_no: item3.part.part_no,
        outcome: EgressOutcome::DeadLetter {
            reason: CompactString::new("ESME_RTHROTTLED_MAX"),
        },
        settle_late_bill: None,
    })
    .await
    .unwrap();

    assert_eq!(log.pending_count(&key1), 0);
    assert_eq!(log.pending_count(&key2), 0);

    // Shutdown & reopen to verify DLQ persistence in fjall.
    log.shutdown().await.unwrap();
    drop(log);
    let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();

    // list_dlq unfiltered & filtered by cid + limit.
    let all = log.list_dlq(None, 100).await.unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(log.list_dlq(None, 2).await.unwrap().len(), 2);

    let only_c1 = log.list_dlq(Some(&cid1), 100).await.unwrap();
    assert_eq!(only_c1.len(), 2);
    let only_c2 = log.list_dlq(Some(&cid2), 100).await.unwrap();
    assert_eq!(only_c2.len(), 1);
    assert_eq!(only_c2[0].parent_msg_id, parent3);
    assert_eq!(only_c2[0].reason, "ESME_RTHROTTLED_MAX");

    // Find parent1 entry and verify uid was preserved from ChargeToken.
    let e1 = only_c1
        .iter()
        .find(|e| e.parent_msg_id == parent1)
        .expect("parent1 in DLQ");
    assert_eq!(e1.uid, Uid::new("u1").unwrap());
    assert_eq!(e1.part_no, 1);
    assert_eq!(e1.total_parts, 1);

    // Replay e1: should re-enqueue into active WAL and remove from DLQ.
    assert!(log.replay_dlq(&e1.id).await.unwrap());
    assert!(!log.replay_dlq(&e1.id).await.unwrap());
    assert!(!log.replay_dlq("nonexistent-id").await.unwrap());

    assert_eq!(log.pending_count(&key1), 1);
    let replayed = log.lease(&key1, 10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].part.parent_msg_id, parent1);
    assert!(replayed[0].charge.is_some());
    assert!(replayed[0].dlr_origin.is_some());

    // Remaining in DLQ: 1 on smpp_01, 1 on smpp_02.
    assert_eq!(log.list_dlq(None, 100).await.unwrap().len(), 2);

    // Purge only smpp_01.
    let purged_c1 = log.purge_dlq(Some(&cid1)).await.unwrap();
    assert_eq!(purged_c1, 1);
    assert!(log.list_dlq(Some(&cid1), 100).await.unwrap().is_empty());
    assert_eq!(log.list_dlq(Some(&cid2), 100).await.unwrap().len(), 1);

    // Purge all remaining.
    let purged_all = log.purge_dlq(None).await.unwrap();
    assert_eq!(purged_all, 1);
    assert!(log.list_dlq(None, 100).await.unwrap().is_empty());
    assert_eq!(log.purge_dlq(None).await.unwrap(), 0);

    log.shutdown().await.unwrap();
}

#[tokio::test]
async fn sqlite_cdr_store_lifecycle_retries_filters_analytics_and_prune() {
    let dir = tempdir().unwrap();
    let pool = open_sqlite_pool(dir.path().join("cdr.db")).await.unwrap();
    let store = StandaloneCdrStore::from_pool(pool).await.unwrap();

    let day1 = chrono::DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let day2 = chrono::DateTime::parse_from_rfc3339("2026-12-02T14:30:00Z")
        .unwrap()
        .with_timezone(&Utc);

    // 1. Message 1: Submitted -> Acked (2 trials) -> DlrUpdated (DELIVRD)
    let m1 = Uuid::now_v7();
    store
        .upsert_submit_log(&SubmitLogUpsert {
            msg_id: m1,
            server_msgid: None,
            client_ref: Some(CompactString::new("camp-alpha")),
            uid: Some(CompactString::new("u1")),
            gid: Some(CompactString::new("g1")),
            source_connector: CompactString::new("v2"),
            routed_cid: Some(CompactString::new("smsc1")),
            source_addr: CompactString::new("ACME"),
            destination_addr: CompactString::new("6281111111"),
            parts: 2,
            unit_rate_micros: 25_000,
            total_charge_micros: 50_000,
            short_message: Some("** 10 byte content **".to_owned()),
            status: CompactString::new("SUBMITTED"),
            status_code: None,
            dlr_err: None,
            trials: 0,
            increment_trials: false,
            tags: vec![CompactString::new("otp")],
            ts: day1,
        })
        .await
        .unwrap();

    let row = store.get_submit_log(m1).await.unwrap().unwrap();
    assert_eq!(row.status, "SUBMITTED");
    assert_eq!(row.trials, 0);
    assert_eq!(row.client_ref.as_deref(), Some("camp-alpha"));

    // Acked attempt 1
    store
        .upsert_submit_log(&SubmitLogUpsert {
            msg_id: m1,
            server_msgid: Some(CompactString::new("SMSC-1")),
            client_ref: Some(CompactString::new("camp-alpha")),
            uid: Some(CompactString::new("u1")),
            gid: Some(CompactString::new("g1")),
            source_connector: CompactString::new("v2"),
            routed_cid: Some(CompactString::new("smsc1")),
            source_addr: CompactString::new("ACME"),
            destination_addr: CompactString::new("6281111111"),
            parts: 2,
            unit_rate_micros: 25_000,
            total_charge_micros: 50_000,
            short_message: Some("** 10 byte content **".to_owned()),
            status: CompactString::new("ESME_ROK"),
            status_code: Some(CompactString::new("0x00000000")),
            dlr_err: None,
            trials: 1,
            increment_trials: true,
            tags: vec![CompactString::new("otp")],
            ts: day1 + ChronoDuration::seconds(1),
        })
        .await
        .unwrap();

    // Acked second part / retry increments trials -> 2
    store
        .upsert_submit_log(&SubmitLogUpsert {
            msg_id: m1,
            server_msgid: Some(CompactString::new("SMSC-1")),
            client_ref: Some(CompactString::new("camp-alpha")),
            uid: Some(CompactString::new("u1")),
            gid: Some(CompactString::new("g1")),
            source_connector: CompactString::new("v2"),
            routed_cid: Some(CompactString::new("smsc1")),
            source_addr: CompactString::new("ACME"),
            destination_addr: CompactString::new("6281111111"),
            parts: 2,
            unit_rate_micros: 25_000,
            total_charge_micros: 50_000,
            short_message: Some("** 10 byte content **".to_owned()),
            status: CompactString::new("ESME_ROK"),
            status_code: Some(CompactString::new("0x00000000")),
            dlr_err: None,
            trials: 2,
            increment_trials: true,
            tags: vec![CompactString::new("otp")],
            ts: day1 + ChronoDuration::seconds(2),
        })
        .await
        .unwrap();

    let row = store.get_submit_log(m1).await.unwrap().unwrap();
    assert_eq!(row.status, "ESME_ROK");
    assert_eq!(row.trials, 2);
    assert_eq!(row.server_msgid.as_deref(), Some("SMSC-1"));

    // DlrUpdated -> DELIVRD
    let updated = store
        .update_submit_status(&SubmitLogStatusUpdate {
            msg_id: m1,
            server_msgid: Some(CompactString::new("SMSC-1")),
            status: CompactString::new("DELIVRD"),
            status_code: None,
            dlr_err: Some(CompactString::new("000")),
            trials: None,
            ts: day1 + ChronoDuration::seconds(5),
        })
        .await
        .unwrap();
    assert!(updated);
    let row = store.get_submit_log(m1).await.unwrap().unwrap();
    assert_eq!(row.status, "DELIVRD");
    assert_eq!(row.dlr_err.as_deref(), Some("000"));
    assert_eq!(row.trials, 2);

    // 2. Message 2 (day1): Submitted -> Acked (stays sent/ESME_ROK)
    let m2 = Uuid::now_v7();
    store
        .upsert_submit_log(&SubmitLogUpsert {
            msg_id: m2,
            server_msgid: Some(CompactString::new("SMSC-2")),
            client_ref: Some(CompactString::new("camp-alpha")),
            uid: Some(CompactString::new("u1")),
            gid: Some(CompactString::new("g1")),
            source_connector: CompactString::new("http"),
            routed_cid: Some(CompactString::new("smsc1")),
            source_addr: CompactString::new("ACME"),
            destination_addr: CompactString::new("6282222222"),
            parts: 1,
            unit_rate_micros: 10_000,
            total_charge_micros: 10_000,
            short_message: None,
            status: CompactString::new("ESME_ROK"),
            status_code: Some(CompactString::new("0x00000000")),
            dlr_err: None,
            trials: 1,
            increment_trials: true,
            tags: vec![],
            ts: day1 + ChronoDuration::seconds(10),
        })
        .await
        .unwrap();

    // 3. Message 3 (day2): Submitted -> DeadLettered
    let m3 = Uuid::now_v7();
    store
        .upsert_submit_log(&SubmitLogUpsert {
            msg_id: m3,
            server_msgid: None,
            client_ref: Some(CompactString::new("camp-beta")),
            uid: Some(CompactString::new("u2")),
            gid: Some(CompactString::new("g2")),
            source_connector: CompactString::new("grpc"),
            routed_cid: Some(CompactString::new("smsc2")),
            source_addr: CompactString::new("BANK"),
            destination_addr: CompactString::new("6283333333"),
            parts: 1,
            unit_rate_micros: 20_000,
            total_charge_micros: 20_000,
            short_message: None,
            status: CompactString::new("SUBMITTED"),
            status_code: None,
            dlr_err: None,
            trials: 0,
            increment_trials: false,
            tags: vec![],
            ts: day2,
        })
        .await
        .unwrap();
    store
        .update_submit_status(&SubmitLogStatusUpdate {
            msg_id: m3,
            server_msgid: None,
            status: CompactString::new("DEAD_LETTER"),
            status_code: Some(CompactString::new("0x00000058")),
            dlr_err: Some(CompactString::new("EsmeRthrottled")),
            trials: Some(3),
            ts: day2 + ChronoDuration::seconds(30),
        })
        .await
        .unwrap();

    // Query filtering & pagination
    let all = store
        .query_submit_logs(&SubmitLogQuery {
            limit: 2,
            offset: 0,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(all.total, 3);
    assert_eq!(all.items.len(), 2);
    assert_eq!(all.items[0].msg_id, m3); // newest first

    let by_ref = store
        .query_submit_logs(&SubmitLogQuery {
            client_ref: Some("camp-alpha".into()),
            status: Some("delivrd".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(by_ref.total, 1);
    assert_eq!(by_ref.items[0].msg_id, m1);

    // Analytics summary (global and filtered)
    let summary = store
        .analytics_summary(&CdrAnalyticsFilter::default())
        .await
        .unwrap();
    assert_eq!(summary.total_messages, 3);
    assert_eq!(summary.delivered, 1);
    assert_eq!(summary.sent, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.total_charge_micros, 80_000);

    let g1_summary = store
        .analytics_summary(&CdrAnalyticsFilter {
            gid: Some("g1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(g1_summary.total_messages, 2);
    assert_eq!(g1_summary.delivered, 1);
    assert_eq!(g1_summary.sent, 1);
    assert_eq!(g1_summary.failed, 0);
    assert_eq!(g1_summary.total_charge_micros, 60_000);

    // Analytics daily
    let daily = store
        .analytics_daily(&CdrAnalyticsFilter::default())
        .await
        .unwrap();
    assert_eq!(daily.len(), 2);
    assert_eq!(daily[0].date, "2026-12-01");
    assert_eq!(daily[0].total_messages, 2);
    assert_eq!(daily[0].delivered, 1);
    assert_eq!(daily[0].sent, 1);
    assert_eq!(daily[1].date, "2026-12-02");
    assert_eq!(daily[1].total_messages, 1);
    assert_eq!(daily[1].failed, 1);

    // Retention prune
    let pruned = store.prune_before(day2).await.unwrap();
    assert_eq!(pruned, 2);
    let remaining = store
        .query_submit_logs(&SubmitLogQuery::default())
        .await
        .unwrap();
    assert_eq!(remaining.total, 1);
    assert_eq!(remaining.items[0].msg_id, m3);
}
