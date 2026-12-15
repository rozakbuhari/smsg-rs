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
            lease_generation: 0,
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
async fn rotating_wal_concurrent_batch_does_not_reap_uncommitted_segments() {
    let dir = tempdir().unwrap();
    let cfg = WalConfig {
        segment_max_entries: 4,
        ..WalConfig::default()
    };
    let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);

    {
        let (log, _) = StandaloneMessageLog::open(dir.path(), cfg.clone(), 0).unwrap();
        let log = std::sync::Arc::new(log);

        // Submit 20 concurrent ingresses so multiple commands share a single group-commit batch
        // and trigger segment rotation mid-batch while `live_entries` is still deferred.
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let log = log.clone();
            set.spawn(async move {
                log.append_ingress(sample_envelope("smpp_01", 0))
                    .await
                    .unwrap()
            });
        }
        while let Some(res) = set.join_next().await {
            res.unwrap();
        }

        assert_eq!(log.pending_count(&key), 20);
        assert!(
            log.active_segment_count() >= 5,
            "expected >= 5 segments after 20 concurrent ingresses with segment_max_entries=4, got {}",
            log.active_segment_count()
        );
        log.shutdown().await.unwrap();
    }

    // Reopen from disk and verify none of the rotated-out segments were prematurely dropped.
    let (log2, report) = StandaloneMessageLog::open(dir.path(), cfg, 0).unwrap();
    assert_eq!(
        report.recovered_pending, 20,
        "all 20 messages across mid-batch rotated segments must survive recovery"
    );

    // Concurrently settle all 20 messages and verify all drained segments are reaped before
    // `settle_egress` returns.
    let leased = log2.lease(&key, 20, Duration::from_secs(30)).await.unwrap();
    assert_eq!(leased.len(), 20);
    let log2 = std::sync::Arc::new(log2);
    let mut set = tokio::task::JoinSet::new();
    for item in leased {
        let log2 = log2.clone();
        set.spawn(async move {
            log2.settle_egress(EgressDisposition {
                record_id: item.record_id,
                parent_msg_id: item.part.parent_msg_id,
                part_no: item.part.part_no,
                outcome: EgressOutcome::Ack {
                    smsc_msg_id: Some(CompactString::new("ack")),
                    status: 0,
                },
                settle_late_bill: None,
                lease_generation: 0,
            })
            .await
            .unwrap();
        });
    }
    while let Some(res) = set.join_next().await {
        res.unwrap();
    }

    assert_eq!(log2.pending_count(&key), 0);
    assert_eq!(
        log2.active_segment_count(),
        1,
        "only the active segment should remain after concurrent settles complete"
    );
    log2.shutdown().await.unwrap();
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
            lease_generation: 0,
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
            lease_generation: 0,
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
    drop(log2);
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
            lease_generation: 0,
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
        lease_generation: 0,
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

#[tokio::test]
async fn standalone_apply_quota_change_does_not_lose_other_users_uncheckpointed_charges() {
    use std::sync::Arc;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("ledger.db");
    let wal_dir = dir.path().join("wal");

    let uid_a = Uid::new("user_a").unwrap();
    let uid_b = Uid::new("user_b").unwrap();

    {
        let ledger = Arc::new(StandaloneLedger::open(&db_path).await.unwrap());
        let (log, _) = StandaloneMessageLog::open(&wal_dir, WalConfig::default(), 0).unwrap();
        let log = Arc::new(log);
        let log_ref = log.clone();
        ledger.attach_wal_seq_provider(Arc::new(move || log_ref.last_wal_seq()));

        ledger
            .ensure_user(
                &uid_a,
                &MtQuotas {
                    balance: Some(Money::from_micros(10_000_000)),
                    submit_sm_count: Some(10),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        ledger
            .ensure_user(
                &uid_b,
                &MtQuotas {
                    balance: Some(Money::from_micros(10_000_000)),
                    submit_sm_count: Some(10),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // User A submits a message (2.0 early charge) and appends to WAL without checkpointing.
        let spec_a = ChargeSpec {
            required_balance: Money::from_micros(2_000_000),
            early_charge: Money::from_micros(2_000_000),
            late_charge: Money::ZERO,
            sms_count: 1,
            parts: 1,
        };
        let res_a = match ledger.try_charge_fast(&uid_a, &spec_a) {
            FastCharge::Reserved(r) => r,
            other => panic!("expected Reserved, got {other:?}"),
        };
        let parent_a = Uuid::now_v7();
        log.append_ingress(IngressEnvelope {
            parent_msg_id: parent_a,
            parts: smallvec![sample_part("smpp_01", 0, parent_a, 1)],
            charge: Some(res_a.token),
            dlr_origin: None,
        })
        .await
        .unwrap();
        assert!(log.last_wal_seq() >= 1);

        // Admin modifies User B's quota: this MUST also flush User A's dirty balance atomically
        // instead of advancing `checkpoint_wal_seq` past User A's uncheckpointed WAL charges.
        let updated_b = ledger
            .apply_quota_change(
                &uid_b,
                QuotaOp::AdjustBalance(Money::from_micros(5_000_000)),
            )
            .await
            .unwrap();
        assert_eq!(updated_b.balance, Some(Money::from_micros(15_000_000)));

        log.shutdown().await.unwrap();
    }

    // Reopen from disk simulating crash immediately after User B's quota mutation.
    let ledger2 = StandaloneLedger::open(&db_path).await.unwrap();
    let watermarks = ledger2.user_checkpoint_watermarks();
    let (log2, report) = StandaloneMessageLog::open_with_watermarks(
        &wal_dir,
        WalConfig::default(),
        ledger2.checkpoint_wal_seq(),
        &watermarks,
    )
    .unwrap();

    // User A's charge was persisted atomically with User B's update and is NOT skipped or replayed twice.
    assert_eq!(
        ledger2.get_quotas(&uid_a).unwrap().balance,
        Some(Money::from_micros(8_000_000))
    );
    assert_eq!(ledger2.get_quotas(&uid_a).unwrap().submit_sm_count, Some(9));
    assert_eq!(
        ledger2.get_quotas(&uid_b).unwrap().balance,
        Some(Money::from_micros(15_000_000))
    );
    assert!(report.uncheckpointed_early_charges.is_empty());

    log2.shutdown().await.unwrap();
    drop(log2);

    // Also verify `from_pool` uses MIN(wal_seq) rather than MAX(wal_seq) if rows are ever skewed.
    let pool = open_sqlite_pool(&db_path).await.unwrap();
    sqlx::query("UPDATE user_quotas SET wal_seq = 0, lease_seq = 0 WHERE uid = ?1")
        .bind(uid_a.as_str())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE user_quotas SET wal_seq = 99 WHERE uid = ?1")
        .bind(uid_b.as_str())
        .execute(&pool)
        .await
        .unwrap();
    let ledger3 = StandaloneLedger::from_pool(pool).await.unwrap();
    assert_eq!(
        ledger3.checkpoint_wal_seq(),
        0,
        "global checkpoint_wal_seq must be MIN(wal_seq) so User A's charges <= User B's wal_seq are never skipped"
    );
    let (_log3, report3) = StandaloneMessageLog::open_with_watermarks(
        &wal_dir,
        WalConfig::default(),
        ledger3.checkpoint_wal_seq(),
        &ledger3.user_checkpoint_watermarks(),
    )
    .unwrap();
    assert_eq!(report3.uncheckpointed_early_charges.len(), 1);
    assert_eq!(report3.uncheckpointed_early_charges[0].1.uid, uid_a);
    _log3.shutdown().await.unwrap();
}

#[tokio::test]
async fn standalone_split_billing_escrow_prevents_concurrent_overdraft_and_supports_refund() {
    use crate::RefundEvent;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("escrow.db");
    let uid = Uid::new("split_user").unwrap();

    let ledger = StandaloneLedger::open(&db_path).await.unwrap();
    ledger
        .ensure_user(
            &uid,
            &MtQuotas {
                balance: Some(Money::from_micros(1_500_000)), // $1.50
                early_decrement_percent: Some(50),
                submit_sm_count: Some(5),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let spec = ChargeSpec {
        required_balance: Money::from_micros(1_000_000), // $1.00 total
        early_charge: Money::from_micros(500_000),       // $0.50 early
        late_charge: Money::from_micros(500_000),        // $0.50 late
        sms_count: 1,
        parts: 1,
    };

    // Submit 1 succeeds: balance drops by early ($0.50 -> $1.00) and escrows late ($0.50).
    let res1 = match ledger.try_charge_fast(&uid, &spec) {
        FastCharge::Reserved(r) => r,
        other => panic!("expected Reserved, got {other:?}"),
    };
    assert_eq!(
        ledger.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(1_000_000))
    );
    assert_eq!(
        ledger.escrowed_balance(&uid),
        Some(Money::from_micros(500_000))
    );

    // Concurrent Submit 2 MUST be denied because spendable = $1.00 - $0.50 escrow = $0.50 < $1.00!
    assert!(matches!(
        ledger.try_charge_fast(&uid, &spec),
        FastCharge::Denied(_)
    ));

    // Aborting Submit 1 refunds early AND releases escrow, allowing Submit 2 to succeed.
    ledger.abort_charge(res1).await.unwrap();
    assert_eq!(
        ledger.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(1_500_000))
    );
    assert_eq!(ledger.escrowed_balance(&uid), Some(Money::ZERO));
    assert_eq!(ledger.get_quotas(&uid).unwrap().submit_sm_count, Some(5));

    let _res2 = match ledger.try_charge_fast(&uid, &spec) {
        FastCharge::Reserved(r) => r,
        other => panic!("expected Reserved after abort, got {other:?}"),
    };
    assert_eq!(
        ledger.escrowed_balance(&uid),
        Some(Money::from_micros(500_000))
    );

    // Permanent failure refund_charge refunds early + releases escrow + restores sms_count idempotently.
    let failed_msg = Uuid::now_v7();
    let refund = RefundEvent {
        parent_msg_id: failed_msg,
        part_no: 1,
        uid: uid.clone(),
        early_refund: Money::from_micros(500_000),
        late_escrow_release: Money::from_micros(500_000),
        sms_count: 1,
    };
    assert!(ledger.refund_charge(refund.clone()).await.unwrap());
    assert!(!ledger.refund_charge(refund).await.unwrap());
    // Mutually exclusive with settle on the same (parent_msg_id, part_no).
    assert!(
        !ledger
            .settle(BillingEvent {
                parent_msg_id: failed_msg,
                part_no: 1,
                uid: uid.clone(),
                amount: Money::from_micros(500_000),
            })
            .await
            .unwrap()
    );
    assert_eq!(
        ledger.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(1_500_000))
    );
    assert_eq!(ledger.escrowed_balance(&uid), Some(Money::ZERO));
    assert_eq!(ledger.get_quotas(&uid).unwrap().submit_sm_count, Some(5));

    // Multipart escrow: 3 parts @ $0.50 each (early $0.10/part = $0.30, late $0.40/part = $1.20).
    let multi_spec = ChargeSpec {
        required_balance: Money::from_micros(1_500_000),
        early_charge: Money::from_micros(300_000),
        late_charge: Money::from_micros(400_000),
        sms_count: 3,
        parts: 3,
    };
    let _res_multi = match ledger.try_charge_fast(&uid, &multi_spec) {
        FastCharge::Reserved(r) => r,
        other => panic!("expected Reserved for 3-part SMS, got {other:?}"),
    };
    assert_eq!(
        ledger.escrowed_balance(&uid),
        Some(Money::from_micros(1_200_000))
    );
    let multi_parent = Uuid::now_v7();
    for part_no in 1..=3u8 {
        assert!(
            ledger
                .settle(BillingEvent {
                    parent_msg_id: multi_parent,
                    part_no,
                    uid: uid.clone(),
                    amount: Money::from_micros(400_000),
                })
                .await
                .unwrap()
        );
    }
    assert_eq!(ledger.get_quotas(&uid).unwrap().balance, Some(Money::ZERO));
    assert_eq!(ledger.escrowed_balance(&uid), Some(Money::ZERO));
    assert_eq!(ledger.get_quotas(&uid).unwrap().submit_sm_count, Some(2));
}

#[tokio::test]
async fn standalone_checkpoint_wal_race_and_crash_safe_settled_dedup() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("race.db");
    let wal_dir = dir.path().join("wal");
    let uid = Uid::new("race_user").unwrap();
    let settled_msg = Uuid::now_v7();

    let raced_token;
    let uncheckpointed_token;

    {
        let ledger = StandaloneLedger::open(&db_path).await.unwrap();
        let (log, _) = StandaloneMessageLog::open(&wal_dir, WalConfig::default(), 0).unwrap();

        ledger
            .ensure_user(
                &uid,
                &MtQuotas {
                    balance: Some(Money::from_micros(10_000_000)),
                    submit_sm_count: Some(10),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // Simulate checkpoint-vs-WAL race:
        // 1. Ingress deducts in memory (lease_seq = 1) BEFORE WAL append (last_wal_seq = 0).
        let spec = ChargeSpec {
            required_balance: Money::from_micros(2_000_000),
            early_charge: Money::from_micros(2_000_000),
            late_charge: Money::ZERO,
            sms_count: 1,
            parts: 1,
        };
        let res1 = match ledger.try_charge_fast(&uid, &spec) {
            FastCharge::Reserved(r) => r,
            other => panic!("expected Reserved, got {other:?}"),
        };
        raced_token = res1.token.clone();

        // 2. Late settlement occurs in memory BEFORE WAL Ack persists.
        assert!(
            ledger
                .settle(BillingEvent {
                    parent_msg_id: settled_msg,
                    part_no: 1,
                    uid: uid.clone(),
                    amount: Money::from_micros(800_000),
                })
                .await
                .unwrap()
        );

        // 3. Checkpoint runs while WAL seq is still 0 (capturing res1 AND settled_msg in SQLite!).
        ledger.checkpoint_to_sqlite(0).await.unwrap();

        // 4. Now WAL writes res1 as seq = 1 (> checkpoint_wal_seq = 0).
        let p1 = Uuid::now_v7();
        log.append_ingress(IngressEnvelope {
            parent_msg_id: p1,
            parts: smallvec![sample_part("smpp_01", 0, p1, 1)],
            charge: Some(res1.token),
            dlr_origin: None,
        })
        .await
        .unwrap();

        // 5. A second charge (lease_seq = 2) happens AFTER checkpoint and writes WAL seq = 2.
        let res2 = match ledger.try_charge_fast(&uid, &spec) {
            FastCharge::Reserved(r) => r,
            other => panic!("expected Reserved, got {other:?}"),
        };
        uncheckpointed_token = res2.token.clone();
        let p2 = Uuid::now_v7();
        log.append_ingress(IngressEnvelope {
            parent_msg_id: p2,
            parts: smallvec![sample_part("smpp_01", 0, p2, 1)],
            charge: Some(res2.token),
            dlr_origin: None,
        })
        .await
        .unwrap();

        log.shutdown().await.unwrap();
    }

    // Reopen after crash:
    let ledger2 = StandaloneLedger::open(&db_path).await.unwrap();
    // Pre-replay SQLite balance reflects res1 (-2.0) and settled_msg (-0.8) = 7.2.
    assert_eq!(
        ledger2.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(7_200_000))
    );

    // 1. WAL recovery with per-user watermarks MUST skip res1 (seq=1, lease_seq=1) and ONLY
    //    return res2 (seq=2, lease_seq=2)!
    let (log2, report) = StandaloneMessageLog::open_with_watermarks(
        &wal_dir,
        WalConfig::default(),
        ledger2.checkpoint_wal_seq(),
        &ledger2.user_checkpoint_watermarks(),
    )
    .unwrap();
    assert_eq!(report.uncheckpointed_early_charges.len(), 1);
    assert_eq!(
        report.uncheckpointed_early_charges[0].1.lease_seq,
        uncheckpointed_token.lease_seq
    );

    // 2. Even if both charges are passed to `replay_early_charges`, res1 is skipped and ONLY res2 applies!
    let replayed = ledger2
        .replay_early_charges(&[(1, raced_token), (2, uncheckpointed_token)])
        .await
        .unwrap();
    assert_eq!(replayed, 1);
    assert_eq!(
        ledger2.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(5_200_000))
    );
    assert_eq!(ledger2.get_quotas(&uid).unwrap().submit_sm_count, Some(8));

    // 3. Crash-safe `settled_dedup`: re-delivering settled_msg after restart MUST NOT double-charge!
    assert!(
        !ledger2
            .settle(BillingEvent {
                parent_msg_id: settled_msg,
                part_no: 1,
                uid: uid.clone(),
                amount: Money::from_micros(800_000),
            })
            .await
            .unwrap()
    );
    assert_eq!(
        ledger2.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(5_200_000))
    );

    log2.shutdown().await.unwrap();
    drop(log2);
}

#[tokio::test]
async fn standalone_dlr_smsc_id_reuse_per_reg_expiry_and_eviction_no_resurrection() {
    let dir = tempdir().unwrap();
    let store = StandaloneDlrStore::open(dir.path(), DlrConfig::default()).unwrap();
    let cid = Cid::new("smpp_01").unwrap();

    // 1. Carrier SMSC message ID reuse within 72h: `on_submit_resp` overwrites `Dispatched`.
    let reuse_key = DlrKey::new(cid.clone(), "REUSED-42");
    let msg1 = Uuid::now_v7();
    let reg1 = DlrRegistration {
        parent_msg_id: msg1,
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 3600,
        cdr_meta: None,
    };
    assert!(
        store
            .on_submit_resp(reuse_key.clone(), reg1)
            .await
            .unwrap()
            .is_empty()
    );
    let r1 = store
        .on_receipt(
            reuse_key.clone(),
            sample_receipt("REUSED-42", "DELIVRD", true),
        )
        .await
        .unwrap();
    assert_eq!(r1.map(|r| r.parent_msg_id), Some(msg1));

    // Duplicate receipt for msg1 is still suppressed.
    assert!(
        store
            .on_receipt(
                reuse_key.clone(),
                sample_receipt("REUSED-42", "DELIVRD", true)
            )
            .await
            .unwrap()
            .is_none()
    );

    // Carrier reuses "REUSED-42" for a brand-new message `msg2`.
    let msg2 = Uuid::now_v7();
    let reg2 = DlrRegistration {
        parent_msg_id: msg2,
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 3600,
        cdr_meta: None,
    };
    assert!(
        store
            .on_submit_resp(reuse_key.clone(), reg2)
            .await
            .unwrap()
            .is_empty()
    );
    let r2 = store
        .on_receipt(
            reuse_key.clone(),
            sample_receipt("REUSED-42", "DELIVRD", true),
        )
        .await
        .unwrap();
    assert_eq!(
        r2.map(|r| r.parent_msg_id),
        Some(msg2),
        "reused SMSC message ID must correlate with the new registration"
    );

    // 2. Per-registration `expiry_secs` enforcement (and 72h default fallback when 0).
    let base_ts: i64 = 1_750_000_000;
    let short_key = DlrKey::new(cid.clone(), "SHORT-TTL");
    let short_msg = Uuid::now_v7();
    let short_reg = DlrRegistration {
        parent_msg_id: short_msg,
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 60,
        cdr_meta: None,
    };
    store
        .on_submit_resp_at_time(short_key.clone(), short_reg, base_ts)
        .unwrap();
    // Before 60s expiry: intermediate receipt correlates.
    assert_eq!(
        store
            .on_receipt_at_time(
                short_key.clone(),
                sample_receipt("SHORT-TTL", "ACCEPTD", false),
                base_ts + 30,
            )
            .unwrap()
            .map(|r| r.parent_msg_id),
        Some(short_msg)
    );
    // After 60s expiry (even within same hour bucket): receipt is rejected as expired.
    assert!(
        store
            .on_receipt_at_time(
                short_key.clone(),
                sample_receipt("SHORT-TTL", "DELIVRD", true),
                base_ts + 61,
            )
            .unwrap()
            .is_none()
    );

    // `expiry_secs == 0` falls back to 72h default.
    let def_key = DlrKey::new(cid.clone(), "DEFAULT-TTL");
    let def_msg = Uuid::now_v7();
    let def_reg = DlrRegistration {
        parent_msg_id: def_msg,
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 0,
        cdr_meta: None,
    };
    store
        .on_submit_resp_at_time(def_key.clone(), def_reg, base_ts)
        .unwrap();
    assert_eq!(
        store
            .on_receipt_at_time(
                def_key,
                sample_receipt("DEFAULT-TTL", "DELIVRD", true),
                base_ts + 3600,
            )
            .unwrap()
            .map(|r| r.parent_msg_id),
        Some(def_msg)
    );

    // 3. `evict_hours_before` invalidates `moka` cache entries and prevents resurrecting dropped buckets.
    let old_key = DlrKey::new(cid, "OLD-EVICT-100");
    let old_reg = DlrRegistration {
        parent_msg_id: Uuid::now_v7(),
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 3600,
        cdr_meta: None,
    };
    store
        .on_submit_resp_at_hour(old_key.clone(), old_reg, 100)
        .unwrap();
    let evicted = store.evict_hours_before(200).unwrap();
    assert_eq!(evicted, 1);
    let count_after_evict = store.active_hour_keyspace_count();
    // Stale moka entry must NOT match, and writing a receipt must NOT recreate `dlr_100`.
    assert!(
        store
            .on_receipt(old_key, sample_receipt("OLD-EVICT-100", "DELIVRD", true))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.active_hour_keyspace_count(),
        count_after_evict,
        "dropped hourly keyspace must not be resurrected"
    );
}

#[tokio::test]
async fn standalone_replay_dlq_zeros_early_charge_and_refreshes_timestamps() {
    use crate::ChargeToken;

    let dir = tempdir().unwrap();
    let cid = Cid::new("smpp_01").unwrap();
    let key = PartitionKey::new(cid.clone(), 0);
    let parent = Uuid::now_v7();

    let mut part = sample_part("smpp_01", 0, parent, 1);
    let two_hours_ago = Utc::now() - ChronoDuration::hours(2);
    part.created_at = two_hours_ago;
    part.expires_at = Some(two_hours_ago + ChronoDuration::hours(1)); // Already expired 1 hour ago!

    let cp_after_dlq;
    {
        let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
        log.append_ingress(IngressEnvelope {
            parent_msg_id: parent,
            parts: smallvec![part],
            charge: Some(ChargeToken {
                uid: Uid::new("u1").unwrap(),
                lease_id: Uuid::now_v7(),
                lease_seq: 1,
                early: Money::from_micros(500_000),
                late: Money::from_micros(500_000),
                parts: 1,
            }),
            dlr_origin: Some(sample_dlr_origin("smpp_01")),
        })
        .await
        .unwrap();

        let leased = log.lease(&key, 1, Duration::from_secs(30)).await.unwrap();
        log.settle_egress(EgressDisposition {
            record_id: leased[0].record_id,
            parent_msg_id: parent,
            part_no: 1,
            outcome: EgressOutcome::DeadLetter {
                reason: CompactString::new("validity_expired"),
            },
            settle_late_bill: None,
            lease_generation: 0,
        })
        .await
        .unwrap();

        cp_after_dlq = log.last_wal_seq();
        let dlq_entries = log.list_dlq(None, 10).await.unwrap();
        assert_eq!(dlq_entries.len(), 1);

        assert!(log.replay_dlq(&dlq_entries[0].id).await.unwrap());
        log.shutdown().await.unwrap();
    }

    // Reopen from disk as if crashed right after `replay_dlq` before next checkpoint.
    let (log2, report) =
        StandaloneMessageLog::open(dir.path(), WalConfig::default(), cp_after_dlq).unwrap();
    assert!(
        report.uncheckpointed_early_charges.is_empty(),
        "replayed DLQ message must NOT emit uncheckpointed early charges on crash recovery"
    );

    let replayed = log2.lease(&key, 1, Duration::from_secs(30)).await.unwrap();
    assert_eq!(replayed.len(), 1);
    let now = Utc::now();
    assert!(
        (now - replayed[0].part.created_at).num_seconds().abs() < 10,
        "created_at must be refreshed on replay_dlq"
    );
    let exp = replayed[0]
        .part
        .expires_at
        .expect("expires_at should be preserved and shifted forward");
    assert!(
        exp > now + ChronoDuration::minutes(55),
        "expires_at should be shifted forward by original 1h TTL, got {exp}"
    );
    let c = replayed[0]
        .charge
        .as_ref()
        .expect("charge metadata retained");
    assert_eq!(c.early, Money::ZERO);
    assert_eq!(c.parts, 0);
    assert_eq!(c.late, Money::from_micros(500_000));

    log2.shutdown().await.unwrap();
    drop(log2);
}

#[tokio::test]
async fn standalone_delay_queue_cancels_on_settle_and_enforces_max_queue_depth() {
    use crate::StoreError;

    let dir = tempdir().unwrap();
    let cfg = WalConfig {
        max_queue_depth: 5,
        ..WalConfig::default()
    };
    let (log, _) = StandaloneMessageLog::open(dir.path(), cfg, 0).unwrap();
    let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);

    // 1. Enqueue up to max_queue_depth = 5 succeeds; 6th returns StoreError::QueueFull.
    for _ in 0..5 {
        log.append_ingress(sample_envelope("smpp_01", 0))
            .await
            .unwrap();
    }
    let err = log
        .append_ingress(sample_envelope("smpp_01", 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err, StoreError::QueueFull { current: 5, max: 5 }),
        "expected QueueFull, got {err:?}"
    );

    // 2. Lease all 5 with long 60s TTL -> DelayQueue holds 5 active timers.
    let leased = log.lease(&key, 5, Duration::from_secs(60)).await.unwrap();
    assert_eq!(leased.len(), 5);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(log.active_delay_timer_count(), 5);

    // Extend lease on item 0: old timer is replaced, total remains 5 (no leak!).
    assert!(
        log.extend_lease(leased[0].record_id, Duration::from_secs(120))
            .await
            .unwrap()
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(log.active_delay_timer_count(), 5);

    // 3. Settle all 5 -> DelayQueue timers are actively cancelled down to 0!
    for item in leased {
        log.settle_egress(EgressDisposition {
            record_id: item.record_id,
            parent_msg_id: item.part.parent_msg_id,
            part_no: item.part.part_no,
            outcome: EgressOutcome::Ack {
                smsc_msg_id: Some(CompactString::new("ok")),
                status: 0,
            },
            settle_late_bill: None,
            lease_generation: 0,
        })
        .await
        .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        log.active_delay_timer_count(),
        0,
        "settling all in-flight parts must cancel all DelayQueue timers"
    );

    // Queue space freed -> new ingress succeeds again.
    log.append_ingress(sample_envelope("smpp_01", 0))
        .await
        .unwrap();

    log.shutdown().await.unwrap();
}

#[test]
fn cluster_local_lease_expiry_fencing_escrow_and_live_quotas() {
    use crate::cluster::ledger::{LocalUserLease, local_lease_deadline};
    use std::time::Instant;

    let uid = Uid::new("cluster_u1").unwrap();
    let lease = LocalUserLease::new(MtQuotas {
        balance: Some(Money::from_micros(10_000_000)), // $10.00 total
        early_decrement_percent: Some(50),
        submit_sm_count: Some(10),
        ..Default::default()
    });

    // Install a $1.50 local lease expiring in 30s.
    let now = Instant::now();
    let exp = now + Duration::from_secs(30);
    {
        let mut st = lease.state.lock();
        st.lease_id = Some(Uuid::now_v7());
        st.expires_at = Some(exp);
        st.remaining_balance = 1_500_000;
        st.remaining_sms = 5;
    }

    let spec = ChargeSpec {
        required_balance: Money::from_micros(1_000_000),
        early_charge: Money::from_micros(500_000),
        late_charge: Money::from_micros(500_000),
        sms_count: 1,
        parts: 1,
    };

    // 1. Expired lease MUST return FastCharge::NeedsAsync (fencing local spend before PG reap).
    assert!(matches!(
        lease.try_reserve_local_at(&uid, &spec, exp + Duration::from_millis(1)),
        FastCharge::NeedsAsync
    ));

    // 2. Non-expired lease reserves $1.00 ($0.50 early + $0.50 escrow), leaving $0.50 remaining.
    assert!(matches!(
        lease.try_reserve_local_at(&uid, &spec, now),
        FastCharge::Reserved(_)
    ));
    {
        let st = lease.state.lock();
        assert_eq!(st.remaining_balance, 500_000);
        assert_eq!(st.spent_balance_unflushed, 500_000);
        assert_eq!(st.escrow_balance_unflushed, 500_000);
        assert_eq!(st.remaining_sms, 4);
        assert_eq!(st.spent_sms_unflushed, 1);
    }

    // 3. Second concurrent reserve ($1.00 required, only $0.50 remaining) forces slow path (no overdraft!).
    assert!(matches!(
        lease.try_reserve_local_at(&uid, &spec, now),
        FastCharge::NeedsAsync
    ));

    // 4. `effective_quotas()` reflects real-time balance & sms minus local unflushed spend!
    let live = lease.effective_quotas();
    assert_eq!(live.balance, Some(Money::from_micros(9_500_000)));
    assert_eq!(live.submit_sm_count, Some(9));

    // 5. Fenced lease immediately forces slow path.
    lease.state.lock().fenced = true;
    let small_spec = ChargeSpec {
        required_balance: Money::from_micros(100_000),
        early_charge: Money::from_micros(100_000),
        late_charge: Money::ZERO,
        sms_count: 1,
        parts: 1,
    };
    assert!(matches!(
        lease.try_reserve_local_at(&uid, &small_spec, now),
        FastCharge::NeedsAsync
    ));

    // 6. Safety margin on `local_lease_deadline`: expires strictly before full TTL.
    let deadline = local_lease_deadline(Duration::from_secs(60));
    let remaining = deadline.saturating_duration_since(Instant::now());
    assert!(remaining <= Duration::from_secs(56));
    assert!(remaining >= Duration::from_secs(50));
}

#[tokio::test]
async fn cluster_attempts_offset_and_nats_client_config_validation() {
    use crate::cluster::log::compute_cluster_attempts;
    use crate::cluster::redact_nats_url;
    use crate::{NatsClientConfig, build_nats_connect_options};

    // 1. Cluster attempt counter matches standalone (0 on first delivery, 1 on first retry).
    assert_eq!(compute_cluster_attempts(1, 0), 0);
    assert_eq!(compute_cluster_attempts(2, 0), 1);
    assert_eq!(compute_cluster_attempts(1, 2), 2);
    assert_eq!(compute_cluster_attempts(3, 1), 3);

    // 2. NATS URL userinfo redaction & Debug redaction of secrets.
    assert_eq!(
        redact_nats_url("nats://admin:s3cr3t@nats.internal:4222"),
        "nats://***@nats.internal:4222"
    );
    assert_eq!(
        redact_nats_url("tls://nats.internal:4222"),
        "tls://nats.internal:4222"
    );
    let secret_cfg = NatsClientConfig {
        token: Some("tok-super-secret".into()),
        username: Some("nats_user".into()),
        password: Some("pw-super-secret".into()),
        creds_path: None,
        tls_enabled: true,
        tls_ca_cert: None,
    };
    let dbg = format!("{secret_cfg:?}");
    assert!(!dbg.contains("tok-super-secret"));
    assert!(!dbg.contains("pw-super-secret"));
    assert!(dbg.contains("[REDACTED]"));

    // 3. `build_nats_connect_options` validation.
    build_nats_connect_options(&NatsClientConfig::default())
        .await
        .expect("default options valid");
    build_nats_connect_options(&NatsClientConfig {
        token: Some("valid-token".into()),
        tls_enabled: true,
        ..Default::default()
    })
    .await
    .expect("token + TLS options valid");
    build_nats_connect_options(&NatsClientConfig {
        username: Some("u".into()),
        password: Some("p".into()),
        ..Default::default()
    })
    .await
    .expect("user/password options valid");

    // Empty token rejected.
    assert!(
        build_nats_connect_options(&NatsClientConfig {
            token: Some(String::new()),
            ..Default::default()
        })
        .await
        .is_err()
    );
    // Partial username without password rejected.
    assert!(
        build_nats_connect_options(&NatsClientConfig {
            username: Some("only_user".into()),
            password: None,
            ..Default::default()
        })
        .await
        .is_err()
    );
    // Nonexistent CA cert rejected.
    assert!(
        build_nats_connect_options(&NatsClientConfig {
            tls_ca_cert: Some("/nonexistent/path/to/ca.pem".into()),
            ..Default::default()
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn nats_creds_file_validation_and_connect_options() {
    use crate::{NatsClientConfig, StoreError, build_nats_connect_options};

    // Synthetic TestUser JWT + NKey user seed fixture (non-secret test vector).
    const VALID_CREDS: &str = "\
-----BEGIN NATS USER JWT-----
eyJ0eXAiOiJKV1QiLCJhbGciOiJlZDI1NTE5LW5rZXkifQ.eyJqdGkiOiJMN1dBT1hJU0tPSUZNM1QyNEhMQ09ENzJRT1czQkNVWEdETjRKVU1SSUtHTlQ3RzdZVFRRIiwiaWF0IjoxNjUxNzkwOTgyLCJpc3MiOiJBRFRRUzdaQ0ZWSk5XNTcyNkdPWVhXNVRTQ1pGTklRU0hLMlpHWVVCQ0Q1RDc3T1ROTE9PS1pPWiIsIm5hbWUiOiJUZXN0VXNlciIsInN1YiI6IlVBRkhHNkZVRDJVVTRTREZWQUZVTDVMREZPMlhNNFdZTTc2VU5YVFBKWUpLN0VFTVlSQkhUMlZFIiwibmF0cyI6eyJwdWIiOnt9LCJzdWIiOnt9LCJzdWJzIjotMSwiZGF0YSI6LTEsInBheWxvYWQiOi0xLCJ0eXBlIjoidXNlciIsInZlcnNpb24iOjJ9fQ.bp2-Jsy33l4ayF7Ku1MNdJby4WiMKUrG-rSVYGBusAtV3xP4EdCa-zhSNUaBVIL3uYPPCQYCEoM1pCUdOnoJBg
------END NATS USER JWT------

-----BEGIN USER NKEY SEED-----
SUACH75SWCM5D2JMJM6EKLR2WDARVGZT4QC6LX3AGHSWOMVAKERABBBRWM
------END USER NKEY SEED------
";

    let dir = tempdir().unwrap();

    // 1. Valid `.creds` file with trailing newline succeeds.
    let valid_path = dir.path().join("valid.creds");
    std::fs::write(&valid_path, VALID_CREDS).unwrap();
    build_nats_connect_options(&NatsClientConfig {
        creds_path: Some(valid_path.clone()),
        tls_enabled: true,
        ..Default::default()
    })
    .await
    .expect("valid .creds file must construct ConnectOptions");

    // 2. Valid `.creds` file WITHOUT trailing newline still succeeds.
    let no_nl_path = dir.path().join("no_newline.creds");
    std::fs::write(&no_nl_path, VALID_CREDS.trim_end()).unwrap();
    build_nats_connect_options(&NatsClientConfig {
        creds_path: Some(no_nl_path),
        ..Default::default()
    })
    .await
    .expect("valid .creds file without trailing newline must succeed");

    // 3. Missing `.creds` file returns StoreError::Nats.
    let missing_err = build_nats_connect_options(&NatsClientConfig {
        creds_path: Some(dir.path().join("does-not-exist.creds")),
        ..Default::default()
    })
    .await
    .expect_err("missing .creds file must fail");
    assert!(
        matches!(missing_err, StoreError::Nats(_)),
        "expected StoreError::Nats, got {missing_err:?}"
    );

    // 4. Malformed `.creds` file missing NKEY SEED block returns StoreError::Cluster.
    let no_seed_path = dir.path().join("missing_seed.creds");
    std::fs::write(
        &no_seed_path,
        "-----BEGIN NATS USER JWT-----\neyJ0eXAiOiJKV1QifQ.e30.sig\n------END NATS USER JWT------\n",
    )
    .unwrap();
    let no_seed_err = build_nats_connect_options(&NatsClientConfig {
        creds_path: Some(no_seed_path),
        ..Default::default()
    })
    .await
    .expect_err("creds missing NKEY SEED must fail");
    assert!(
        matches!(no_seed_err, StoreError::Cluster(_)),
        "expected StoreError::Cluster, got {no_seed_err:?}"
    );

    // 5. Malformed `.creds` file missing JWT block returns StoreError::Cluster.
    let no_jwt_path = dir.path().join("missing_jwt.creds");
    std::fs::write(
        &no_jwt_path,
        "-----BEGIN USER NKEY SEED-----\nSUACH75SWCM5D2JMJM6EKLR2WDARVGZT4QC6LX3AGHSWOMVAKERABBBRWM\n------END USER NKEY SEED------\n",
    )
    .unwrap();
    let no_jwt_err = build_nats_connect_options(&NatsClientConfig {
        creds_path: Some(no_jwt_path),
        ..Default::default()
    })
    .await
    .expect_err("creds missing JWT must fail");
    assert!(
        matches!(no_jwt_err, StoreError::Cluster(_)),
        "expected StoreError::Cluster, got {no_jwt_err:?}"
    );

    // 6. `.creds` file with valid headers but corrupted NKey seed returns StoreError::Cluster.
    let bad_seed_path = dir.path().join("bad_seed.creds");
    std::fs::write(
        &bad_seed_path,
        "-----BEGIN NATS USER JWT-----\neyJ0eXAiOiJKV1QifQ.e30.sig\n------END NATS USER JWT------\n\n-----BEGIN USER NKEY SEED-----\nNOT_A_VALID_NKEY_SEED_CHECKSUM\n------END USER NKEY SEED------\n",
    )
    .unwrap();
    let bad_seed_err = build_nats_connect_options(&NatsClientConfig {
        creds_path: Some(bad_seed_path),
        ..Default::default()
    })
    .await
    .expect_err("creds with invalid NKey seed must fail");
    assert!(
        matches!(bad_seed_err, StoreError::Cluster(_)),
        "expected StoreError::Cluster, got {bad_seed_err:?}"
    );
}

#[tokio::test]
async fn standalone_sqlite_schema_migrates_legacy_user_quotas_without_lease_seq() {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy.db");

    // Create a legacy `user_quotas` table without `lease_seq` or `settled_bills`.
    let opts = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE user_quotas (
            uid TEXT PRIMARY KEY NOT NULL,
            balance_micros INTEGER,
            sms_count INTEGER,
            early_percent INTEGER,
            http_throughput REAL,
            smpps_throughput REAL,
            wal_seq INTEGER NOT NULL DEFAULT 0
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_quotas (uid, balance_micros, sms_count, wal_seq)
         VALUES ('legacy_u', 4000000, 12, 7)",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Opening StandaloneLedger migrates the table seamlessly and loads existing quotas.
    let ledger = StandaloneLedger::from_pool(pool).await.unwrap();
    assert_eq!(ledger.checkpoint_wal_seq(), 7);
    let uid = Uid::new("legacy_u").unwrap();
    let q = ledger.get_quotas(&uid).unwrap();
    assert_eq!(q.balance, Some(Money::from_micros(4_000_000)));
    assert_eq!(q.submit_sm_count, Some(12));
    ledger.checkpoint_to_sqlite(10).await.unwrap();
    assert_eq!(ledger.checkpoint_wal_seq(), 10);
}

fn append_unknown_proto_field(buf: &mut Vec<u8>, field_number: u32, payload: &[u8]) {
    // Wire type 2 (length-delimited): key = (field_number << 3) | 2
    let mut key = (field_number << 3) | 2;
    while key >= 0x80 {
        buf.push(((key & 0x7F) as u8) | 0x80);
        key >>= 7;
    }
    buf.push(key as u8);
    let mut len = payload.len();
    while len >= 0x80 {
        buf.push(((len & 0x7F) as u8) | 0x80);
        len >>= 7;
    }
    buf.push(len as u8);
    buf.extend_from_slice(payload);
}

#[test]
fn wire_roundtrip_forward_compat_and_version_rejection() {
    use crate::wire::{
        MAGIC_CLUSTER_MT, MAGIC_DLQ, MAGIC_DLR, MAGIC_DLR_PENDING, MAGIC_WAL,
        SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1, WireChargeToken, WireDlqRecord, WireDlrEntry,
        WireDlrEntryState, WireDlrOrigin, WireDlrRegistration, WireIngressEnvelope,
        WirePendingOrigin, WireStoredDlrRegistration, WireTimestamp, WireWalEntry,
        WireWalEntryKind, WireWalIngress, check_schema_version_header,
    };
    use crate::{ClusterQueuePayload, DlqEntry, DlrCdrMeta};
    use smsg_core::{CustomTlv, TlvValueType};

    let parent_id = Uuid::now_v7();
    let mut part = sample_part("smpp_01", 2, parent_id, 1);
    part.custom_tlvs.push(CustomTlv {
        tag: 0x1400,
        value_type: TlvValueType::COctetString,
        value: Bytes::from_static(b"DLT_PE_12345\0"),
    });
    part.sar_ref = Some(42);
    part.validity_period = Some(CompactString::new("000001000000000R"));
    part.traceparent = Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into());
    part.client_ref = Some(CompactString::new("camp-42"));
    part.uid = Some(CompactString::new("u_wire"));
    part.gid = Some(CompactString::new("g_wire"));
    part.source_connector = Some(CompactString::new("v2"));
    part.unit_rate_micros = 12_500;
    part.total_charge_micros = 25_000;
    part.tags = smallvec![CompactString::new("otp"), CompactString::new("priority")];

    let charge = crate::ChargeToken {
        uid: Uid::new("u_wire").unwrap(),
        lease_id: Uuid::now_v7(),
        lease_seq: 99,
        early: Money::from_micros(12_500),
        late: Money::from_micros(12_500),
        parts: 2,
    };
    let origin = DlrOrigin::Smpps {
        system_id: CompactString::new("esme_alpha"),
        source_addr: CompactString::new("BRAND"),
        destination_addr: CompactString::new("6281234567890"),
        source_addr_ton: 5,
        source_addr_npi: 0,
        dest_addr_ton: 1,
        dest_addr_npi: 1,
        registered_delivery: 1,
        sub_date: Utc::now(),
    };

    // 1. WAL framing (`SMGW\x01`) + forward-compat unknown protobuf field tag 99 + future version error.
    let env = IngressEnvelope {
        parent_msg_id: parent_id,
        parts: smallvec![part.clone()],
        charge: Some(charge.clone()),
        dlr_origin: Some(origin.clone()),
    };
    let wire_wal = WireWalEntry {
        kind: Some(WireWalEntryKind::Ingress(WireWalIngress {
            base_record_id: 777,
            env: Some(WireIngressEnvelope::from(&env)),
            skip_early_recovery: false,
        })),
    };
    let mut wal_bytes = wire_wal.encode_wal();
    assert_eq!(&wal_bytes[..4], MAGIC_WAL);
    assert_eq!(wal_bytes[4], 1);
    assert_eq!(WireWalEntry::decode_wal(&wal_bytes).unwrap(), wire_wal);

    append_unknown_proto_field(&mut wal_bytes, 99, b"v070_future_wal_field");
    assert_eq!(
        WireWalEntry::decode_wal(&wal_bytes).unwrap(),
        wire_wal,
        "older WAL reader must safely skip unknown protobuf field tags"
    );

    let mut future_wal = wal_bytes.clone();
    future_wal[4] = 2;
    let err = WireWalEntry::decode_wal(&future_wal).unwrap_err();
    assert!(
        err.to_string()
            .contains("unsupported SMGW wire schema version 2"),
        "unexpected error: {err}"
    );

    // 2. DLQ framing (`SMDL\x01`) + forward-compat.
    let dlq_entry = DlqEntry {
        id: Uuid::now_v7().to_string(),
        cid: Cid::new("smpp_01").unwrap(),
        parent_msg_id: parent_id,
        part_no: 1,
        total_parts: 1,
        uid: Uid::new("u_wire").unwrap(),
        source_addr: part.source_addr.clone(),
        destination_addr: part.destination_addr.clone(),
        priority: 2,
        reason: "ESME_RSUBMITFAIL".into(),
        dead_lettered_at: Utc::now(),
    };
    let wire_dlq = WireDlqRecord::from_parts(&dlq_entry, &part, Some(&charge), Some(&origin));
    let mut dlq_bytes = wire_dlq.encode_dlq();
    assert_eq!(&dlq_bytes[..4], MAGIC_DLQ);
    assert_eq!(dlq_bytes[4], 1);
    append_unknown_proto_field(&mut dlq_bytes, 99, b"v070_dlq_meta");
    let (dec_entry, dec_part, dec_charge, dec_origin) = WireDlqRecord::decode_dlq(&dlq_bytes)
        .unwrap()
        .into_parts()
        .unwrap();
    assert_eq!(dec_entry, dlq_entry);
    assert_eq!(dec_part, part);
    assert_eq!(dec_charge, Some(charge.clone()));
    assert_eq!(dec_origin, Some(origin.clone()));

    // 3. DLR framing (`SMDR\x01`) & PendingOrigin (`SMPO\x01`) + forward-compat.
    let dlr_reg = DlrRegistration {
        parent_msg_id: parent_id,
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 3600,
        cdr_meta: Some(DlrCdrMeta {
            uid: Some(CompactString::new("u_wire")),
            gid: Some(CompactString::new("g_wire")),
            client_ref: Some(CompactString::new("camp-42")),
            source_connector: Some(CompactString::new("v2")),
            source_addr: part.source_addr.clone(),
            destination_addr: part.destination_addr.clone(),
            parts: 1,
            unit_rate_micros: 12_500,
            total_charge_micros: 12_500,
            tags: smallvec![CompactString::new("otp")],
        }),
    };
    let wire_dlr = WireDlrEntry {
        state: Some(WireDlrEntryState::Registered(Box::new(
            WireStoredDlrRegistration {
                reg: Some(WireDlrRegistration::from(&dlr_reg)),
                expires_at_unix: Some(1_800_000_000),
            },
        ))),
    };
    let mut dlr_bytes = wire_dlr.encode_dlr();
    assert_eq!(&dlr_bytes[..4], MAGIC_DLR);
    assert_eq!(dlr_bytes[4], 1);
    append_unknown_proto_field(&mut dlr_bytes, 105, b"future_dlr_ext");
    assert_eq!(WireDlrEntry::decode_dlr(&dlr_bytes).unwrap(), wire_dlr);

    let wire_pending = WirePendingOrigin {
        origin: Some(WireDlrOrigin::from(&origin)),
        expires_at: Some(WireTimestamp::from(Utc::now())),
    };
    let mut pending_bytes = wire_pending.encode_pending();
    assert_eq!(&pending_bytes[..4], MAGIC_DLR_PENDING);
    assert_eq!(pending_bytes[4], 1);
    append_unknown_proto_field(&mut pending_bytes, 77, b"future_pending_ext");
    assert_eq!(
        WirePendingOrigin::decode_pending(&pending_bytes).unwrap(),
        wire_pending
    );

    // 4. Cluster MT payload (`SMMT\x01`) + forward-compat + NATS schema header check.
    let cluster_payload = ClusterQueuePayload {
        part: part.clone(),
        charge: Some(charge),
        dlr_origin: Some(origin),
    };
    let mut mt_bytes = cluster_payload.encode_wire();
    assert_eq!(&mt_bytes[..4], MAGIC_CLUSTER_MT);
    assert_eq!(mt_bytes[4], 1);
    append_unknown_proto_field(&mut mt_bytes, 99, b"future_cluster_mt_tag");
    assert_eq!(
        ClusterQueuePayload::decode_wire(&mt_bytes).unwrap(),
        cluster_payload
    );

    let mut hdrs = async_nats::HeaderMap::new();
    assert!(check_schema_version_header(None, SCHEMA_VERSION_V1).is_ok());
    hdrs.insert(SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1);
    assert!(check_schema_version_header(Some(&hdrs), SCHEMA_VERSION_V1).is_ok());
    let mut future_hdrs = async_nats::HeaderMap::new();
    future_hdrs.insert(SCHEMA_VERSION_HEADER, "2");
    let hdr_err = check_schema_version_header(Some(&future_hdrs), SCHEMA_VERSION_V1).unwrap_err();
    assert!(
        hdr_err.to_string().contains("X-Smsg-Schema-Version"),
        "unexpected header error: {hdr_err}"
    );
    let _ = WireChargeToken::from(&cluster_payload.charge.unwrap());
}

#[tokio::test]
async fn v053_sqlite_database_upgrades_cleanly_to_v060_without_sqlx_migrations() {
    use crate::{
        ApiKeyRecord, StandaloneStoreConfig, open_sqlite_pool_with_config,
        run_sqlite_migrations_at_path,
    };
    use sqlx::Row;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("v053_prod.db");

    // 1. Seed a legacy v0.5.3 SQLite DB using exact old CREATE TABLE DDL (no `_sqlx_migrations`,
    //    no `tenant_id`, no `buy_rate_micros`/`margin_micros`, no `api_keys`).
    let opts = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true)
        .foreign_keys(true);
    let legacy_pool = SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .unwrap();

    for ddl in [
        "CREATE TABLE groups (gid TEXT PRIMARY KEY NOT NULL, enabled INTEGER NOT NULL)",
        "CREATE TABLE users (
            uid TEXT PRIMARY KEY NOT NULL,
            gid TEXT NOT NULL,
            username TEXT NOT NULL UNIQUE,
            payload_json TEXT NOT NULL,
            FOREIGN KEY (gid) REFERENCES groups(gid) ON DELETE CASCADE
        )",
        "CREATE INDEX idx_users_gid ON users(gid)",
        "CREATE TABLE smpp_connectors (cid TEXT PRIMARY KEY NOT NULL, payload_json TEXT NOT NULL)",
        "CREATE TABLE http_connectors (cid TEXT PRIMARY KEY NOT NULL, payload_json TEXT NOT NULL)",
        "CREATE TABLE filters (fid TEXT PRIMARY KEY NOT NULL, kind TEXT NOT NULL, payload_json TEXT NOT NULL)",
        "CREATE TABLE mt_routes (route_order INTEGER PRIMARY KEY NOT NULL, kind TEXT NOT NULL, payload_json TEXT NOT NULL)",
        "CREATE TABLE mo_routes (route_order INTEGER PRIMARY KEY NOT NULL, kind TEXT NOT NULL, payload_json TEXT NOT NULL)",
        "CREATE TABLE mt_interceptors (interceptor_order INTEGER PRIMARY KEY NOT NULL, kind TEXT NOT NULL, payload_json TEXT NOT NULL)",
        "CREATE TABLE mo_interceptors (interceptor_order INTEGER PRIMARY KEY NOT NULL, kind TEXT NOT NULL, payload_json TEXT NOT NULL)",
        "CREATE TABLE user_quotas (
            uid TEXT PRIMARY KEY NOT NULL,
            balance_micros INTEGER,
            sms_count INTEGER,
            early_percent INTEGER,
            http_throughput REAL,
            smpps_throughput REAL,
            wal_seq INTEGER NOT NULL DEFAULT 0,
            lease_seq INTEGER NOT NULL DEFAULT 0
        )",
        "CREATE TABLE settled_bills (
            parent_msg_id TEXT NOT NULL,
            part_no INTEGER NOT NULL,
            settled_at INTEGER NOT NULL,
            PRIMARY KEY (parent_msg_id, part_no)
        )",
        "CREATE TABLE submit_log (
            msg_id TEXT PRIMARY KEY NOT NULL,
            server_msgid TEXT,
            client_ref TEXT,
            uid TEXT,
            gid TEXT,
            source_connector TEXT NOT NULL,
            routed_cid TEXT,
            source_addr TEXT NOT NULL,
            destination_addr TEXT NOT NULL,
            parts INTEGER NOT NULL DEFAULT 1,
            unit_rate_micros INTEGER NOT NULL DEFAULT 0,
            total_charge_micros INTEGER NOT NULL DEFAULT 0,
            short_message TEXT,
            status TEXT NOT NULL,
            status_code TEXT,
            dlr_err TEXT,
            trials INTEGER NOT NULL DEFAULT 0,
            tags_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )",
        "CREATE INDEX idx_submit_log_status ON submit_log(status)",
    ] {
        sqlx::query(ddl).execute(&legacy_pool).await.unwrap();
    }

    let seed_group = Group {
        gid: Gid::new("corp").unwrap(),
        enabled: true,
    };
    let seed_user = User::new(
        Uid::new("u_legacy").unwrap(),
        seed_group.gid.clone(),
        "alice",
        PasswordHash::hash_argon2("secret").unwrap(),
    );
    let seed_msg_id = Uuid::now_v7();
    let now_rfc3339 = Utc::now().to_rfc3339();

    sqlx::query("INSERT INTO groups (gid, enabled) VALUES (?1, ?2)")
        .bind(seed_group.gid.as_str())
        .bind(1i64)
        .execute(&legacy_pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users (uid, gid, username, payload_json) VALUES (?1, ?2, ?3, ?4)")
        .bind(seed_user.uid.as_str())
        .bind(seed_user.gid.as_str())
        .bind(seed_user.username.as_str())
        .bind(serde_json::to_string(&seed_user).unwrap())
        .execute(&legacy_pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO user_quotas (uid, balance_micros, sms_count, wal_seq, lease_seq)
         VALUES (?1, 9500000, 42, 11, 3)",
    )
    .bind(seed_user.uid.as_str())
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO submit_log (
            msg_id, uid, gid, source_connector, source_addr, destination_addr,
            parts, unit_rate_micros, total_charge_micros, status, trials, tags_json, created_at, updated_at
         ) VALUES (?1, ?2, ?3, 'http', 'SENDER', '6281234567890', 1, 10000, 10000, 'delivrd', 1, '[]', ?4, ?4)",
    )
    .bind(seed_msg_id.to_string())
    .bind(seed_user.uid.as_str())
    .bind(seed_group.gid.as_str())
    .bind(&now_rfc3339)
    .execute(&legacy_pool)
    .await
    .unwrap();

    legacy_pool.close().await;

    // 2. Open with new v0.6.0 Standalone stores (custom pool size) -> triggers sqlx::migrate!.
    let pool = open_sqlite_pool_with_config(
        &db_path,
        &StandaloneStoreConfig {
            sqlite_max_connections: 4,
        },
    )
    .await
    .unwrap();
    let cfg_store = StandaloneConfigStore::from_pool(pool.clone())
        .await
        .unwrap();
    let ledger = StandaloneLedger::from_pool(pool.clone()).await.unwrap();
    let cdr_store = StandaloneCdrStore::from_pool(pool.clone()).await.unwrap();

    // 3. Verify legacy rows survived intact.
    assert_eq!(
        cfg_store.get_group(&seed_group.gid).await.unwrap(),
        Some(seed_group.clone())
    );
    assert_eq!(
        cfg_store
            .get_user(&seed_user.uid)
            .await
            .unwrap()
            .unwrap()
            .username,
        "alice"
    );
    let q = ledger.get_quotas(&seed_user.uid).unwrap();
    assert_eq!(q.balance, Some(Money::from_micros(9_500_000)));
    assert_eq!(q.submit_sm_count, Some(42));

    // Legacy lowercase `delivrd` status was normalized to uppercase `DELIVRD`.
    let migrated_cdr = cdr_store
        .get_by_msg_id(&seed_msg_id.to_string())
        .await
        .unwrap()
        .expect("seeded submit_log row must survive migration");
    assert_eq!(migrated_cdr.status.as_str(), "DELIVRD");
    assert!(
        cdr_store
            .get_by_msg_id("not-a-uuid")
            .await
            .unwrap()
            .is_none()
    );

    // 4. Verify `tenant_id = 'default'` on groups, users, submit_log + nullable margin columns.
    let g_tenant: String = sqlx::query("SELECT tenant_id FROM groups WHERE gid = ?1")
        .bind(seed_group.gid.as_str())
        .fetch_one(&pool)
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(g_tenant, "default");

    let u_tenant: String = sqlx::query("SELECT tenant_id FROM users WHERE uid = ?1")
        .bind(seed_user.uid.as_str())
        .fetch_one(&pool)
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(u_tenant, "default");

    let cdr_row = sqlx::query(
        "SELECT tenant_id, buy_rate_micros, margin_micros FROM submit_log WHERE msg_id = ?1",
    )
    .bind(seed_msg_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cdr_row.try_get::<String, _>(0).unwrap(), "default");
    assert_eq!(cdr_row.try_get::<Option<i64>, _>(1).unwrap(), None);
    assert_eq!(cdr_row.try_get::<Option<i64>, _>(2).unwrap(), None);

    sqlx::query(
        "UPDATE submit_log SET buy_rate_micros = 7000, margin_micros = 3000 WHERE msg_id = ?1",
    )
    .bind(seed_msg_id.to_string())
    .execute(&pool)
    .await
    .unwrap();
    let updated_margin: (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT buy_rate_micros, margin_micros FROM submit_log WHERE msg_id = ?1")
            .bind(seed_msg_id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(updated_margin, (Some(7000), Some(3000)));

    // 5. Verify `_sqlx_migrations` recorded both 0001 and 0002 (plus subsequent migrations).
    let applied_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version <= 2")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(applied_count, 2);
    let total_migrations: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(total_migrations >= 3);

    // 6. Verify `api_keys` CRUD works end-to-end.
    let key = ApiKeyRecord {
        key_id: "key_01".into(),
        key_prefix: "smsg_live_abcd1234".into(),
        key_hash: "blake3:deadbeef".into(),
        uid: seed_user.uid.clone(),
        name: "prod-v2-api".into(),
        scopes: vec!["messages:write".into(), "messages:read".into()],
        created_at: 1_760_000_000,
        expires_at: Some(1_790_000_000),
        revoked_at: None,
        last_used_at: None,
    };
    cfg_store.create_api_key(&key).await.unwrap();
    assert_eq!(
        cfg_store
            .get_api_key_by_prefix("smsg_live_abcd1234")
            .await
            .unwrap(),
        Some(key.clone())
    );
    assert_eq!(
        cfg_store.list_api_keys(Some(&seed_user.uid)).await.unwrap(),
        vec![key.clone()]
    );
    assert_eq!(cfg_store.list_api_keys(None).await.unwrap().len(), 1);
    assert!(
        cfg_store
            .touch_api_key_last_used("key_01", 1_760_000_123)
            .await
            .unwrap()
    );
    assert!(
        cfg_store
            .revoke_api_key("key_01", 1_760_000_999)
            .await
            .unwrap()
    );
    assert!(
        !cfg_store
            .revoke_api_key("key_01", 1_760_001_000)
            .await
            .unwrap()
    );

    let loaded_key = cfg_store
        .get_api_key_by_prefix("smsg_live_abcd1234")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded_key.last_used_at, Some(1_760_000_123));
    assert_eq!(loaded_key.revoked_at, Some(1_760_000_999));

    // 7. Verify `run_sqlite_migrations_at_path` is idempotent on already-migrated DB.
    pool.close().await;
    run_sqlite_migrations_at_path(&db_path).await.unwrap();
}

#[tokio::test]
async fn cdr_status_normalization_and_index_usage() {
    use sqlx::Row;

    let dir = tempdir().unwrap();
    let pool = open_sqlite_pool(dir.path().join("cdr_norm.db"))
        .await
        .unwrap();
    let cdr = StandaloneCdrStore::from_pool(pool.clone()).await.unwrap();

    let msg_id = Uuid::now_v7();
    let ts = Utc::now();
    cdr.upsert_submit_log(&SubmitLogUpsert {
        msg_id,
        server_msgid: None,
        client_ref: Some(CompactString::new("ref-1")),
        uid: Some(CompactString::new("u1")),
        gid: Some(CompactString::new("g1")),
        source_connector: CompactString::new("v2"),
        routed_cid: Some(CompactString::new("smpp_01")),
        source_addr: CompactString::new("SRC"),
        destination_addr: CompactString::new("628111111111"),
        parts: 1,
        unit_rate_micros: 1000,
        total_charge_micros: 1000,
        short_message: Some("hi".into()),
        status: CompactString::new("submitted"),
        status_code: None,
        dlr_err: None,
        trials: 0,
        increment_trials: false,
        tags: vec![],
        ts,
    })
    .await
    .unwrap();

    let row = cdr.get_submit_log(msg_id).await.unwrap().unwrap();
    assert_eq!(row.status.as_str(), "SUBMITTED");

    cdr.update_submit_status(&SubmitLogStatusUpdate {
        msg_id,
        server_msgid: Some(CompactString::new("smsc-99")),
        status: CompactString::new("delivrd"),
        status_code: Some(CompactString::new("0")),
        dlr_err: Some(CompactString::new("000")),
        trials: Some(1),
        ts: ts + ChronoDuration::seconds(1),
    })
    .await
    .unwrap();

    let page = cdr
        .query_submit_logs(&SubmitLogQuery {
            status: Some("delivrd".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].status.as_str(), "DELIVRD");

    // Verify SQLite query planner uses `idx_submit_log_status` when filtering by normalized `status = ?`.
    let plan_rows =
        sqlx::query("EXPLAIN QUERY PLAN SELECT msg_id FROM submit_log WHERE status = ?1")
            .bind("DELIVRD")
            .fetch_all(&pool)
            .await
            .unwrap();
    let plan_text: String = plan_rows
        .iter()
        .filter_map(|r| r.try_get::<String, _>(3).ok())
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        plan_text.contains("idx_submit_log_status"),
        "expected query planner to use idx_submit_log_status, got: {plan_text}"
    );
}

#[test]
fn cluster_store_config_serde_defaults_for_v060_governance() {
    use crate::ClusterStoreConfig;

    let legacy_json = r#"{
        "node_id": "node-a",
        "nats_urls": ["nats://127.0.0.1:4222"],
        "postgres_url": "postgres://smsg:smsg@127.0.0.1:5432/smsg",
        "stream_replicas": 3,
        "lease_ttl_secs": 15,
        "lease_renew_secs": 5,
        "self_fence_secs": 10.0,
        "credit_lease_chunk": 10000000,
        "credit_lease_ttl_secs": 60
    }"#;
    let cfg: ClusterStoreConfig = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(cfg.mt_stream_max_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(cfg.mt_stream_max_msgs, 10_000_000);
    assert_eq!(cfg.mt_stream_max_age_secs, 7 * 86_400);
    assert_eq!(cfg.dlq_stream_max_bytes, 2 * 1024 * 1024 * 1024);
    assert_eq!(cfg.dlq_stream_max_msgs, 5_000_000);
    assert_eq!(cfg.dlq_stream_max_age_secs, 30 * 86_400);
    assert_eq!(cfg.dlr_ttl_hours, 72);
    assert_eq!(cfg.dlr_pending_ttl_hours, 24);
    assert_eq!(cfg.pg_max_connections, 32);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c4_concurrent_settle_and_checkpoint_never_splits_balance_from_settled_bills() {
    use sqlx::Row;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c4_race.db");
    let ledger = Arc::new(StandaloneLedger::open(&db_path).await.unwrap());
    let uid = Uid::new("c4_race_user").unwrap();
    let initial_balance_micros: i64 = 1_000_000_000;
    let settle_amount_micros: i64 = 1_000;

    ledger
        .ensure_user(
            &uid,
            &MtQuotas {
                balance: Some(Money::from_micros(initial_balance_micros)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    ledger.checkpoint_to_sqlite(1).await.unwrap();

    let inspect_pool = open_sqlite_pool(&db_path).await.unwrap();
    let done = Arc::new(AtomicBool::new(false));

    let mut settlers = Vec::new();
    for worker in 0..4usize {
        let l = Arc::clone(&ledger);
        let u = uid.clone();
        settlers.push(tokio::spawn(async move {
            for i in 0..750u64 {
                let ev = BillingEvent {
                    parent_msg_id: Uuid::from_u128(((worker as u128) << 64) | u128::from(i + 1)),
                    part_no: 1,
                    uid: u.clone(),
                    amount: Money::from_micros(settle_amount_micros),
                };
                assert!(l.settle(ev).await.unwrap());
                if i % 8 == 0 {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }

    let cp_ledger = Arc::clone(&ledger);
    let cp_done = Arc::clone(&done);
    let cp_uid = uid.clone();
    let cp_pool = inspect_pool.clone();
    let checkpointer = tokio::spawn(async move {
        let mut seq = 2u64;
        while !cp_done.load(Ordering::Acquire) {
            cp_ledger.checkpoint_to_sqlite(seq).await.unwrap();
            seq += 1;

            let bal_row = sqlx::query("SELECT balance_micros FROM user_quotas WHERE uid = ?1")
                .bind(cp_uid.as_str())
                .fetch_one(&cp_pool)
                .await
                .unwrap();
            let persisted_bal: i64 = bal_row.try_get(0).unwrap();
            let settled_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM settled_bills")
                .fetch_one(&cp_pool)
                .await
                .unwrap();

            let deducted = initial_balance_micros - persisted_bal;
            assert_eq!(
                deducted,
                settled_count * settle_amount_micros,
                "SQLite persisted balance deduction ({deducted}) diverged from settled_bills count ({settled_count})"
            );
        }
    });

    for s in settlers {
        s.await.unwrap();
    }
    done.store(true, Ordering::Release);
    checkpointer.await.unwrap();

    // Final checkpoint must reconcile 100% of all 3,000 settlements.
    ledger.checkpoint_to_sqlite(10_000).await.unwrap();
    let final_bal: i64 =
        sqlx::query_scalar("SELECT balance_micros FROM user_quotas WHERE uid = ?1")
            .bind(uid.as_str())
            .fetch_one(&inspect_pool)
            .await
            .unwrap();
    let final_settled: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM settled_bills")
        .fetch_one(&inspect_pool)
        .await
        .unwrap();
    assert_eq!(final_settled, 3_000);
    assert_eq!(
        final_bal,
        initial_balance_micros - 3_000 * settle_amount_micros
    );
}

#[tokio::test]
async fn c4_split_billing_persists_escrow_across_reopen_and_rejects_overdraft() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c4_escrow_persist.db");
    let uid = Uid::new("c4_split_user").unwrap();
    let spec = ChargeSpec {
        required_balance: Money::from_micros(1_000_000), // $1.00
        early_charge: Money::from_micros(500_000),       // $0.50 early
        late_charge: Money::from_micros(500_000),        // $0.50 late (escrowed)
        sms_count: 1,
        parts: 1,
    };

    {
        let ledger = StandaloneLedger::open(&db_path).await.unwrap();
        ledger
            .ensure_user(
                &uid,
                &MtQuotas {
                    balance: Some(Money::from_micros(1_500_000)), // $1.50
                    early_decrement_percent: Some(50),
                    submit_sm_count: Some(5),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert!(matches!(
            ledger.try_charge_fast(&uid, &spec),
            FastCharge::Reserved(_)
        ));
        assert_eq!(
            ledger.escrowed_balance(&uid),
            Some(Money::from_micros(500_000))
        );
        ledger.checkpoint_to_sqlite(1).await.unwrap();
    }

    // Reopen from SQLite: escrowed_micros MUST survive restart and block overdraft.
    let ledger2 = StandaloneLedger::open(&db_path).await.unwrap();
    assert_eq!(
        ledger2.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(1_000_000))
    );
    assert_eq!(
        ledger2.escrowed_balance(&uid),
        Some(Money::from_micros(500_000))
    );
    assert!(
        matches!(ledger2.try_charge_fast(&uid, &spec), FastCharge::Denied(_)),
        "reopened ledger must preserve escrowed_micros and reject overdraft submission"
    );
}

#[tokio::test]
async fn c4_wal_recovery_restores_escrowed_micros_for_split_and_zero_early_charges() {
    use crate::ChargeToken;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c4_wal_escrow.db");
    let wal_dir = dir.path().join("wal");
    let uid_split = Uid::new("c4_wal_split").unwrap();
    let uid_zero_early = Uid::new("c4_wal_zero").unwrap();
    let zero_early_parent = Uuid::now_v7();

    {
        let ledger = StandaloneLedger::open(&db_path).await.unwrap();
        let (log, _) = StandaloneMessageLog::open(&wal_dir, WalConfig::default(), 0).unwrap();

        ledger
            .ensure_user(
                &uid_split,
                &MtQuotas {
                    balance: Some(Money::from_micros(1_500_000)), // $1.50
                    early_decrement_percent: Some(50),
                    submit_sm_count: Some(5),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        ledger
            .ensure_user(
                &uid_zero_early,
                &MtQuotas {
                    balance: Some(Money::from_micros(1_000_000)), // $1.00
                    early_decrement_percent: Some(1),
                    submit_sm_count: Some(5),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // Checkpoint initial users at WAL seq 0.
        ledger.checkpoint_to_sqlite(0).await.unwrap();

        // 1. Split-billed reservation (50% early / 50% late), uncheckpointed in WAL.
        let split_spec = ChargeSpec {
            required_balance: Money::from_micros(1_000_000),
            early_charge: Money::from_micros(500_000),
            late_charge: Money::from_micros(500_000),
            sms_count: 1,
            parts: 1,
        };
        let split_res = match ledger.try_charge_fast(&uid_split, &split_spec) {
            FastCharge::Reserved(r) => r,
            other => panic!("expected Reserved, got {other:?}"),
        };
        let p_split = Uuid::now_v7();
        log.append_ingress(IngressEnvelope {
            parent_msg_id: p_split,
            parts: smallvec![sample_part("smpp_01", 0, p_split, 1)],
            charge: Some(split_res.token),
            dlr_origin: None,
        })
        .await
        .unwrap();

        // 2. 0%-early / 100%-late charge (including parts = 0 edge case) + uncheckpointed Terminal Ack.
        let zero_early_token = ChargeToken {
            uid: uid_zero_early.clone(),
            lease_id: Uuid::now_v7(),
            lease_seq: 1,
            early: Money::ZERO,
            late: Money::from_micros(600_000),
            parts: 0,
        };
        let rid = log
            .append_ingress(IngressEnvelope {
                parent_msg_id: zero_early_parent,
                parts: smallvec![sample_part("smpp_01", 0, zero_early_parent, 1)],
                charge: Some(zero_early_token),
                dlr_origin: None,
            })
            .await
            .unwrap();
        let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);
        let _leased = log.lease(&key, 2, Duration::from_secs(30)).await.unwrap();
        log.settle_egress(EgressDisposition {
            record_id: rid,
            parent_msg_id: zero_early_parent,
            part_no: 1,
            outcome: EgressOutcome::Ack {
                smsc_msg_id: Some(CompactString::new("smsc-z")),
                status: 0,
            },
            settle_late_bill: Some((uid_zero_early.clone(), Money::from_micros(600_000))),
            lease_generation: 0,
        })
        .await
        .unwrap();

        log.shutdown().await.unwrap();
    }

    // Reopen after crash and replay WAL.
    let ledger2 = StandaloneLedger::open(&db_path).await.unwrap();
    let (_log2, report) = StandaloneMessageLog::open_with_watermarks(
        &wal_dir,
        WalConfig::default(),
        ledger2.checkpoint_wal_seq(),
        &ledger2.user_checkpoint_watermarks(),
    )
    .unwrap();

    assert_eq!(
        report.uncheckpointed_early_charges.len(),
        2,
        "both split-billed and 0%-early/100%-late WAL Ingress entries must be recovered"
    );
    let early_replayed = ledger2
        .replay_early_charges(&report.uncheckpointed_early_charges)
        .await
        .unwrap();
    assert_eq!(early_replayed, 2);

    // Split-billed user must have balance $1.00 and escrow $0.50, blocking another $1.00 submit.
    assert_eq!(
        ledger2.get_quotas(&uid_split).unwrap().balance,
        Some(Money::from_micros(1_000_000))
    );
    assert_eq!(
        ledger2.escrowed_balance(&uid_split),
        Some(Money::from_micros(500_000))
    );
    let overdraft_spec = ChargeSpec {
        required_balance: Money::from_micros(1_000_000),
        early_charge: Money::from_micros(500_000),
        late_charge: Money::from_micros(500_000),
        sms_count: 1,
        parts: 1,
    };
    assert!(matches!(
        ledger2.try_charge_fast(&uid_split, &overdraft_spec),
        FastCharge::Denied(_)
    ));

    // 0%-early / 100%-late user must have escrow $0.60 before billing replay, then $0.40 bal / $0 escrow after.
    assert_eq!(
        ledger2.escrowed_balance(&uid_zero_early),
        Some(Money::from_micros(600_000))
    );
    assert_eq!(report.uncheckpointed_billing.len(), 1);
    let late_replayed = ledger2
        .replay_billing_events(&report.uncheckpointed_billing)
        .await
        .unwrap();
    assert_eq!(late_replayed, 1);
    assert_eq!(
        ledger2.get_quotas(&uid_zero_early).unwrap().balance,
        Some(Money::from_micros(400_000))
    );
    assert_eq!(ledger2.escrowed_balance(&uid_zero_early), Some(Money::ZERO));
}

#[tokio::test]
async fn c4_migration_0003_upgrades_preexisting_user_quotas_with_zero_escrow() {
    use sqlx::Row;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c4_pre0003.db");

    // Create a pre-0003 SQLite database (with lease_seq but WITHOUT escrowed_micros).
    let opts = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE user_quotas (
            uid TEXT PRIMARY KEY NOT NULL,
            balance_micros INTEGER,
            sms_count INTEGER,
            early_percent INTEGER,
            http_throughput REAL,
            smpps_throughput REAL,
            wal_seq INTEGER NOT NULL DEFAULT 0,
            lease_seq INTEGER NOT NULL DEFAULT 0
        )",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_quotas (uid, balance_micros, sms_count, wal_seq, lease_seq)
         VALUES ('pre_0003_user', 3000000, 7, 5, 2)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let ledger = StandaloneLedger::from_pool(pool.clone()).await.unwrap();
    let uid = Uid::new("pre_0003_user").unwrap();
    assert_eq!(
        ledger.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(3_000_000))
    );
    assert_eq!(ledger.escrowed_balance(&uid), Some(Money::ZERO));

    let persisted_escrow: i64 =
        sqlx::query_scalar("SELECT escrowed_micros FROM user_quotas WHERE uid = 'pre_0003_user'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(persisted_escrow, 0);

    // Ensure subsequent 0003 column updates work cleanly.
    let spec = ChargeSpec {
        required_balance: Money::from_micros(1_000_000),
        early_charge: Money::from_micros(500_000),
        late_charge: Money::from_micros(500_000),
        sms_count: 1,
        parts: 1,
    };
    assert!(matches!(
        ledger.try_charge_fast(&uid, &spec),
        FastCharge::Reserved(_)
    ));
    ledger.checkpoint_to_sqlite(6).await.unwrap();
    let updated_row =
        sqlx::query("SELECT balance_micros, escrowed_micros FROM user_quotas WHERE uid = ?1")
            .bind(uid.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(updated_row.try_get::<i64, _>(0).unwrap(), 2_500_000);
    assert_eq!(updated_row.try_get::<i64, _>(1).unwrap(), 500_000);
}

#[tokio::test]
async fn c4_settle_load_error_does_not_poison_settled_dedup() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c4_dedup_err.db");
    let ledger = StandaloneLedger::open(&db_path).await.unwrap();
    let admin_pool = open_sqlite_pool(&db_path).await.unwrap();

    let uid = Uid::new("c4_err_user").unwrap();
    let msg_id = Uuid::now_v7();

    // Force `load_user_from_sqlite` to fail transiently by temporarily renaming `user_quotas`.
    sqlx::query("ALTER TABLE user_quotas RENAME TO user_quotas_bak")
        .execute(&admin_pool)
        .await
        .unwrap();

    let ev = BillingEvent {
        parent_msg_id: msg_id,
        part_no: 1,
        uid: uid.clone(),
        amount: Money::from_micros(250_000),
    };
    let err = ledger
        .settle(ev.clone())
        .await
        .expect_err("missing user_quotas table must return Err");
    let _ = err;

    // Restore table and seed the user row; retrying the same settlement MUST succeed.
    sqlx::query("ALTER TABLE user_quotas_bak RENAME TO user_quotas")
        .execute(&admin_pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_quotas (uid, balance_micros, wal_seq, lease_seq) VALUES (?1, 1000000, 0, 0)")
        .bind(uid.as_str())
        .execute(&admin_pool)
        .await
        .unwrap();

    assert!(
        ledger.settle(ev).await.unwrap(),
        "transient load_user_from_sqlite failure must not poison settled_dedup"
    );
    assert_eq!(
        ledger.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(750_000))
    );
}

#[tokio::test]
async fn c4_checkpoint_failure_restores_pending_settled_and_orphan_settled() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c4_cp_err.db");
    let ledger = StandaloneLedger::open(&db_path).await.unwrap();
    let admin_pool = open_sqlite_pool(&db_path).await.unwrap();

    let known_uid = Uid::new("c4_known_cp").unwrap();
    let unknown_uid = Uid::new("c4_unknown_cp").unwrap();
    ledger
        .ensure_user(
            &known_uid,
            &MtQuotas {
                balance: Some(Money::from_micros(1_000_000)),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let msg_known = Uuid::now_v7();
    let msg_unknown = Uuid::now_v7();
    assert!(
        ledger
            .settle(BillingEvent {
                parent_msg_id: msg_known,
                part_no: 1,
                uid: known_uid.clone(),
                amount: Money::from_micros(200_000),
            })
            .await
            .unwrap()
    );
    assert!(
        ledger
            .settle(BillingEvent {
                parent_msg_id: msg_unknown,
                part_no: 1,
                uid: unknown_uid,
                amount: Money::from_micros(100_000),
            })
            .await
            .unwrap()
    );

    // Force SQLite transaction in `persist_all_dirty_locked` to fail by renaming `settled_bills`.
    sqlx::query("ALTER TABLE settled_bills RENAME TO settled_bills_bak")
        .execute(&admin_pool)
        .await
        .unwrap();
    assert!(ledger.checkpoint_to_sqlite(1).await.is_err());

    // Restore `settled_bills` and retry checkpoint: both known and orphan keys MUST be persisted!
    sqlx::query("ALTER TABLE settled_bills_bak RENAME TO settled_bills")
        .execute(&admin_pool)
        .await
        .unwrap();
    ledger.checkpoint_to_sqlite(2).await.unwrap();

    let settled_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM settled_bills")
        .fetch_one(&admin_pool)
        .await
        .unwrap();
    assert_eq!(settled_count, 2);
}

#[tokio::test]
async fn c5_refund_charge_persists_across_crash_without_advancing_other_user_wal_seq() {
    use crate::RefundEvent;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c5_refund_crash.db");
    let wal_dir = dir.path().join("wal");

    let uid_a = Uid::new("c5_refund_a").unwrap();
    let uid_b = Uid::new("c5_refund_b").unwrap();
    let failed_msg = Uuid::now_v7();
    let other_msg = Uuid::now_v7();

    {
        let ledger = StandaloneLedger::open(&db_path).await.unwrap();
        let (log, _) = StandaloneMessageLog::open(&wal_dir, WalConfig::default(), 0).unwrap();

        for uid in [&uid_a, &uid_b] {
            ledger
                .ensure_user(
                    uid,
                    &MtQuotas {
                        balance: Some(Money::from_micros(2_000_000)),
                        submit_sm_count: Some(5),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
        ledger.checkpoint_to_sqlite(0).await.unwrap();

        // User A submits a split-billed message ($0.50 early, $0.50 late, 1 sms).
        let spec_a = ChargeSpec {
            required_balance: Money::from_micros(1_000_000),
            early_charge: Money::from_micros(500_000),
            late_charge: Money::from_micros(500_000),
            sms_count: 1,
            parts: 1,
        };
        let res_a = match ledger.try_charge_fast(&uid_a, &spec_a) {
            FastCharge::Reserved(r) => r,
            other => panic!("expected Reserved for uid_a, got {other:?}"),
        };
        log.append_ingress(IngressEnvelope {
            parent_msg_id: failed_msg,
            parts: smallvec![sample_part("smpp_01", 0, failed_msg, 1)],
            charge: Some(res_a.token),
            dlr_origin: None,
        })
        .await
        .unwrap();

        // Mid-flight checkpoint persists User A's deducted/escrowed state ($1.50, $0.50 escrow, 4 sms) at wal_seq = 1.
        ledger.checkpoint_to_sqlite(1).await.unwrap();

        // User B submits an uncheckpointed charge ($1.00 early, 1 sms) in the WAL after wal_seq = 1.
        let spec_b = ChargeSpec {
            required_balance: Money::from_micros(1_000_000),
            early_charge: Money::from_micros(1_000_000),
            late_charge: Money::ZERO,
            sms_count: 1,
            parts: 1,
        };
        let res_b = match ledger.try_charge_fast(&uid_b, &spec_b) {
            FastCharge::Reserved(r) => r,
            other => panic!("expected Reserved for uid_b, got {other:?}"),
        };
        log.append_ingress(IngressEnvelope {
            parent_msg_id: other_msg,
            parts: smallvec![sample_part("smpp_01", 0, other_msg, 1)],
            charge: Some(res_b.token),
            dlr_origin: None,
        })
        .await
        .unwrap();

        // Permanent failure refund for User A MUST persist durably without a periodic checkpoint.
        let refund = RefundEvent {
            parent_msg_id: failed_msg,
            part_no: 1,
            uid: uid_a.clone(),
            early_refund: Money::from_micros(500_000),
            late_escrow_release: Money::from_micros(500_000),
            sms_count: 1,
        };
        assert!(ledger.refund_charge(refund).await.unwrap());

        // Simulate crash: drop ledger without calling checkpoint_to_sqlite.
        log.shutdown().await.unwrap();
    }

    // Reopen after crash.
    let ledger2 = StandaloneLedger::open(&db_path).await.unwrap();
    let (_log2, report) = StandaloneMessageLog::open_with_watermarks(
        &wal_dir,
        WalConfig::default(),
        ledger2.checkpoint_wal_seq(),
        &ledger2.user_checkpoint_watermarks(),
    )
    .unwrap();

    // Global checkpoint_wal_seq MUST NOT have advanced past 1.
    assert_eq!(ledger2.checkpoint_wal_seq(), 1);
    assert_eq!(ledger2.user_checkpoint_watermarks()[&uid_a].wal_seq, 1);
    assert_eq!(ledger2.user_checkpoint_watermarks()[&uid_b].wal_seq, 1);

    // User A's refunded balance, released escrow, restored sms_count, and settled_bills dedup key MUST survive.
    assert_eq!(
        ledger2.get_quotas(&uid_a).unwrap().balance,
        Some(Money::from_micros(2_000_000))
    );
    assert_eq!(ledger2.escrowed_balance(&uid_a), Some(Money::ZERO));
    assert_eq!(ledger2.get_quotas(&uid_a).unwrap().submit_sm_count, Some(5));

    // Replaying the same refund or settle after reopen MUST be deduplicated (no double-refund).
    assert!(
        !ledger2
            .refund_charge(RefundEvent {
                parent_msg_id: failed_msg,
                part_no: 1,
                uid: uid_a.clone(),
                early_refund: Money::from_micros(500_000),
                late_escrow_release: Money::from_micros(500_000),
                sms_count: 1,
            })
            .await
            .unwrap()
    );
    assert!(
        !ledger2
            .settle(BillingEvent {
                parent_msg_id: failed_msg,
                part_no: 1,
                uid: uid_a.clone(),
                amount: Money::from_micros(500_000),
            })
            .await
            .unwrap()
    );

    // User B's uncheckpointed WAL early charge MUST NOT be skipped on recovery.
    assert!(
        report
            .uncheckpointed_early_charges
            .iter()
            .any(|(_, tok)| tok.uid == uid_b),
        "uid_b's uncheckpointed WAL early charge must be recovered"
    );
    let replayed = ledger2
        .replay_early_charges(&report.uncheckpointed_early_charges)
        .await
        .unwrap();
    assert_eq!(
        replayed, 1,
        "only uid_b's uncheckpointed charge should replay"
    );
    assert_eq!(
        ledger2.get_quotas(&uid_b).unwrap().balance,
        Some(Money::from_micros(1_000_000))
    );
    assert_eq!(ledger2.get_quotas(&uid_b).unwrap().submit_sm_count, Some(4));
    assert_eq!(
        ledger2.get_quotas(&uid_a).unwrap().balance,
        Some(Money::from_micros(2_000_000))
    );
}

#[tokio::test]
async fn c5_abort_charge_after_midflight_checkpoint_persists_across_crash() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c5_abort_crash.db");
    let uid = Uid::new("c5_abort_user").unwrap();

    {
        let ledger = StandaloneLedger::open(&db_path).await.unwrap();
        ledger
            .ensure_user(
                &uid,
                &MtQuotas {
                    balance: Some(Money::from_micros(2_000_000)),
                    submit_sm_count: Some(5),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let spec = ChargeSpec {
            required_balance: Money::from_micros(1_000_000),
            early_charge: Money::from_micros(500_000),
            late_charge: Money::from_micros(500_000),
            sms_count: 1,
            parts: 1,
        };
        let res = match ledger.try_charge_fast(&uid, &spec) {
            FastCharge::Reserved(r) => r,
            other => panic!("expected Reserved, got {other:?}"),
        };

        // Mid-flight checkpoint captures the reserved (deducted + escrowed) state at wal_seq = 5.
        ledger.checkpoint_to_sqlite(5).await.unwrap();

        // Ingress fails and calls abort_charge, then crashes before any subsequent periodic checkpoint.
        ledger.abort_charge(res).await.unwrap();
    }

    let ledger2 = StandaloneLedger::open(&db_path).await.unwrap();
    assert_eq!(
        ledger2.get_quotas(&uid).unwrap().balance,
        Some(Money::from_micros(2_000_000))
    );
    assert_eq!(ledger2.escrowed_balance(&uid), Some(Money::ZERO));
    assert_eq!(ledger2.get_quotas(&uid).unwrap().submit_sm_count, Some(5));
    assert_eq!(ledger2.user_checkpoint_watermarks()[&uid].wal_seq, 5);
}

#[tokio::test]
async fn c5_persist_single_user_failure_restores_pending_settled() {
    use crate::RefundEvent;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("c5_err_restore.db");
    let ledger = StandaloneLedger::open(&db_path).await.unwrap();
    let admin_pool = open_sqlite_pool(&db_path).await.unwrap();

    let uid = Uid::new("c5_err_user").unwrap();
    ledger
        .ensure_user(
            &uid,
            &MtQuotas {
                balance: Some(Money::from_micros(1_000_000)),
                submit_sm_count: Some(3),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let msg_id = Uuid::now_v7();

    // Force persist_single_user_locked inside refund_charge to fail by renaming `settled_bills`.
    sqlx::query("ALTER TABLE settled_bills RENAME TO settled_bills_bak")
        .execute(&admin_pool)
        .await
        .unwrap();

    let err = ledger
        .refund_charge(RefundEvent {
            parent_msg_id: msg_id,
            part_no: 1,
            uid: uid.clone(),
            early_refund: Money::from_micros(250_000),
            late_escrow_release: Money::ZERO,
            sms_count: 1,
        })
        .await
        .expect_err("missing settled_bills table must fail refund_charge commit");
    let _ = err;

    // Restore `settled_bills` and run checkpoint: restored `pending_settled` key MUST be persisted.
    sqlx::query("ALTER TABLE settled_bills_bak RENAME TO settled_bills")
        .execute(&admin_pool)
        .await
        .unwrap();
    ledger.checkpoint_to_sqlite(1).await.unwrap();

    let settled_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM settled_bills")
        .fetch_one(&admin_pool)
        .await
        .unwrap();
    assert_eq!(settled_count, 1);
}

#[tokio::test]
async fn h21_stale_lease_settle_egress_fenced_across_ack_retry_and_dlq() {
    let dir = tempdir().unwrap();
    let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
    let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);

    for _ in 0..3 {
        log.append_ingress(sample_envelope("smpp_01", 0))
            .await
            .unwrap();
    }

    // Worker A leases all 3 parts with a short 50ms TTL.
    let leased_a = log.lease(&key, 3, Duration::from_millis(50)).await.unwrap();
    assert_eq!(leased_a.len(), 3);
    for item in &leased_a {
        assert!(
            item.lease_generation >= 1,
            "StandaloneMessageLog::lease must assign lease_generation >= 1, got {}",
            item.lease_generation
        );
    }

    // Wait for Worker A's leases to expire and re-enqueue.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while log.pending_count(&key) < 3 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Worker A's leases to expire"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Worker B leases all 3 parts with a fresh 60s TTL.
    let leased_b = log.lease(&key, 3, Duration::from_secs(60)).await.unwrap();
    assert_eq!(leased_b.len(), 3);
    for (a, b) in leased_a.iter().zip(leased_b.iter()) {
        assert_eq!(a.record_id, b.record_id);
        assert!(
            b.lease_generation > a.lease_generation,
            "Worker B generation ({}) must exceed Worker A generation ({})",
            b.lease_generation,
            a.lease_generation
        );
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(log.active_delay_timer_count(), 3);

    // Stale Worker A calls settle_egress with Ack, RetryAt, and DeadLetter using gen A.
    log.settle_egress(EgressDisposition {
        record_id: leased_a[0].record_id,
        parent_msg_id: leased_a[0].part.parent_msg_id,
        part_no: leased_a[0].part.part_no,
        outcome: EgressOutcome::Ack {
            smsc_msg_id: Some(CompactString::new("stale-ack")),
            status: 0,
        },
        settle_late_bill: None,
        lease_generation: leased_a[0].lease_generation,
    })
    .await
    .unwrap();

    log.settle_egress(EgressDisposition {
        record_id: leased_a[1].record_id,
        parent_msg_id: leased_a[1].part.parent_msg_id,
        part_no: leased_a[1].part.part_no,
        outcome: EgressOutcome::RetryAt {
            due: Utc::now(),
            reason: CompactString::new("stale-retry"),
        },
        settle_late_bill: None,
        lease_generation: leased_a[1].lease_generation,
    })
    .await
    .unwrap();

    log.settle_egress(EgressDisposition {
        record_id: leased_a[2].record_id,
        parent_msg_id: leased_a[2].part.parent_msg_id,
        part_no: leased_a[2].part.part_no,
        outcome: EgressOutcome::DeadLetter {
            reason: CompactString::new("stale-dlq"),
        },
        settle_late_bill: None,
        lease_generation: leased_a[2].lease_generation,
    })
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(20)).await;

    // Stale settles must be fenced no-ops:
    // - no DLQ written
    // - no retry re-enqueued
    // - Worker B's lease timers still active
    // - Worker B's in_flight entries still alive
    assert!(
        log.list_dlq(None, 10).await.unwrap().is_empty(),
        "stale DeadLetter must not write to DLQ"
    );
    assert_eq!(
        log.pending_count(&key),
        0,
        "stale RetryAt must not re-enqueue into ready queue"
    );
    assert_eq!(
        log.active_delay_timer_count(),
        3,
        "stale settle_egress must not cancel Worker B's lease timers"
    );
    for b in &leased_b {
        assert!(
            log.extend_lease(b.record_id, Duration::from_secs(60))
                .await
                .unwrap(),
            "Worker B's in_flight entry {:?} must remain alive after stale settle",
            b.record_id
        );
    }

    // Worker B now settles all 3 cleanly with generation B (Ack, Ack, DeadLetter).
    for (idx, b) in leased_b.iter().enumerate() {
        let outcome = if idx == 2 {
            EgressOutcome::DeadLetter {
                reason: CompactString::new("worker-b-dlq"),
            }
        } else {
            EgressOutcome::Ack {
                smsc_msg_id: Some(CompactString::new("worker-b-ok")),
                status: 0,
            }
        };
        log.settle_egress(EgressDisposition {
            record_id: b.record_id,
            parent_msg_id: b.part.parent_msg_id,
            part_no: b.part.part_no,
            outcome,
            settle_late_bill: None,
            lease_generation: b.lease_generation,
        })
        .await
        .unwrap();
    }

    tokio::time::sleep(Duration::from_millis(30)).await;
    let dlq = log.list_dlq(None, 10).await.unwrap();
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].reason, "worker-b-dlq");
    assert_eq!(log.active_delay_timer_count(), 0);
    for b in &leased_b {
        assert!(
            !log.extend_lease(b.record_id, Duration::from_secs(60))
                .await
                .unwrap(),
            "settled record {:?} must be dropped from in_flight",
            b.record_id
        );
    }

    log.shutdown().await.unwrap();
    drop(log);

    // Reopen WAL to verify zero resurrected/unsettled records on disk.
    let (log2, report) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
    assert_eq!(report.recovered_pending, 0);
    assert_eq!(report.recovered_retries, 0);
    log2.shutdown().await.unwrap();
}

#[tokio::test]
async fn h21_stale_retry_timer_after_terminal_settle_does_not_resurrect() {
    let dir = tempdir().unwrap();
    let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
    let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);

    log.append_ingress(sample_envelope("smpp_01", 0))
        .await
        .unwrap();

    let leased = log.lease(&key, 1, Duration::from_secs(30)).await.unwrap();
    assert_eq!(leased.len(), 1);
    let item = &leased[0];
    assert!(item.lease_generation >= 1);

    // Schedule a retry 120ms in the future.
    log.settle_egress(EgressDisposition {
        record_id: item.record_id,
        parent_msg_id: item.part.parent_msg_id,
        part_no: item.part.part_no,
        outcome: EgressOutcome::RetryAt {
            due: Utc::now() + ChronoDuration::milliseconds(120),
            reason: CompactString::new("throttled"),
        },
        settle_late_bill: None,
        lease_generation: item.lease_generation,
    })
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(log.active_delay_timer_count(), 1);
    assert_eq!(log.pending_count(&key), 0);

    // Before the retry timer fires, terminally settle the record via legacy Ack (gen=0).
    log.settle_egress(EgressDisposition {
        record_id: item.record_id,
        parent_msg_id: item.part.parent_msg_id,
        part_no: item.part.part_no,
        outcome: EgressOutcome::Ack {
            smsc_msg_id: Some(CompactString::new("late-ack")),
            status: 0,
        },
        settle_late_bill: None,
        lease_generation: 0,
    })
    .await
    .unwrap();

    // Wait well past the 120ms retry due time; record must NOT resurrect.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        log.active_delay_timer_count(),
        0,
        "terminal settle must cancel any pending retry timer"
    );
    assert_eq!(
        log.pending_count(&key),
        0,
        "stale retry timer must not resurrect terminally settled record"
    );

    log.shutdown().await.unwrap();
    drop(log);

    let (log2, report) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
    assert_eq!(report.recovered_pending, 0);
    assert_eq!(report.recovered_retries, 0);
    log2.shutdown().await.unwrap();
}

#[tokio::test]
async fn h21_extend_lease_preserves_generation_for_settle() {
    let dir = tempdir().unwrap();
    let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
    let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);

    log.append_ingress(sample_envelope("smpp_01", 0))
        .await
        .unwrap();

    let leased = log.lease(&key, 1, Duration::from_millis(80)).await.unwrap();
    assert_eq!(leased.len(), 1);
    let item = &leased[0];
    assert!(item.lease_generation >= 1);

    assert!(
        log.extend_lease(item.record_id, Duration::from_secs(30))
            .await
            .unwrap()
    );

    // Settling with the original `leased.lease_generation` must still succeed after `extend_lease`.
    log.settle_egress(EgressDisposition {
        record_id: item.record_id,
        parent_msg_id: item.part.parent_msg_id,
        part_no: item.part.part_no,
        outcome: EgressOutcome::Ack {
            smsc_msg_id: Some(CompactString::new("extended-ack")),
            status: 0,
        },
        settle_late_bill: None,
        lease_generation: item.lease_generation,
    })
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(log.active_delay_timer_count(), 0);
    assert!(
        !log.extend_lease(item.record_id, Duration::from_secs(30))
            .await
            .unwrap()
    );

    log.shutdown().await.unwrap();
}

#[test]
fn h22_concurrent_eviction_reads_writes_no_deleted_keyspace_errors_or_deadlocks() {
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::{Arc, Barrier};

    let dir = tempdir().unwrap();
    let db = fjall::Database::builder(dir.path()).open().unwrap();
    let store = Arc::new(
        StandaloneDlrStore::open_with_db(
            db.clone(),
            DlrConfig {
                moka_max_capacity: 10_000,
                ..DlrConfig::default()
            },
        )
        .unwrap(),
    );

    let cid = Cid::new("smpp_01").unwrap();
    let base_hour: i64 = 1_000;
    let max_hour: i64 = 1_120;
    let final_cutoff: i64 = max_hour + 10;
    let frontier = Arc::new(AtomicI64::new(base_hour));
    let done = Arc::new(AtomicBool::new(false));
    let worker_threads = 6usize;
    let evictor_threads = 1usize;
    let barrier = Arc::new(Barrier::new(worker_threads + evictor_threads));

    let mut handles = Vec::with_capacity(worker_threads + evictor_threads);

    for tid in 0..worker_threads {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let frontier = Arc::clone(&frontier);
        let done = Arc::clone(&done);
        let cid = cid.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut iter = 0i64;
            while !done.load(Ordering::Acquire) {
                let f = frontier.load(Ordering::Acquire);
                let hour = (f + (iter % 10)).min(max_hour);
                let msg_id_str = format!("H22-W{tid}-{}", iter % 40);
                let key = DlrKey::new(cid.clone(), &msg_id_str);
                let reg = DlrRegistration {
                    parent_msg_id: Uuid::now_v7(),
                    origin: sample_dlr_origin("smpp_01"),
                    expiry_secs: 3600,
                    cdr_meta: None,
                };
                store
                    .on_submit_resp_at_hour(key.clone(), reg, hour)
                    .unwrap();

                // Exercise `load_entry` scanning across multiple hours and `moka` cache hits.
                let receipt_ts = hour * 3600 + 30;
                store
                    .on_receipt_at_time(
                        key,
                        sample_receipt(&msg_id_str, "DELIVRD", iter % 2 == 0),
                        receipt_ts,
                    )
                    .unwrap();
                iter += 1;
            }
        }));
    }

    {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let frontier = Arc::clone(&frontier);
        let done = Arc::clone(&done);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            // Advance in multi-bucket sweeps so workers actively read/write across
            // the full range of buckets while `evict_hours_before` deletes them.
            for sweep_end in (base_hour + 10..=max_hour).step_by(10) {
                std::thread::sleep(Duration::from_millis(5));
                store.evict_hours_before(sweep_end).unwrap();
                frontier.store(sweep_end, Ordering::Release);
            }
            done.store(true, Ordering::Release);
        }));
    }

    for handle in handles {
        handle.join().expect("worker/evictor thread must not panic");
    }

    // Final eviction sweeps all buckets < final_cutoff.
    store.evict_hours_before(final_cutoff).unwrap();
    assert_eq!(store.active_hour_keyspace_count(), 0);

    for name in db.list_keyspace_names() {
        let s: &str = name.as_ref();
        if let Some(suffix) = s.strip_prefix("dlr_")
            && let Ok(hour) = suffix.parse::<i64>()
        {
            assert!(
                hour >= final_cutoff,
                "evicted hour keyspace {s} must not exist or be resurrected in fjall"
            );
        }
    }

    // Post-eviction lookups must never return stale cached entries from < final_cutoff.
    let post_evict_ts = final_cutoff * 3600 + 60;
    for tid in 0..worker_threads {
        for slot in 0..40i64 {
            let msg_id_str = format!("H22-W{tid}-{slot}");
            let key = DlrKey::new(cid.clone(), &msg_id_str);
            let matched = store
                .on_receipt_at_time(
                    key,
                    sample_receipt(&msg_id_str, "DELIVRD", true),
                    post_evict_ts,
                )
                .unwrap();
            assert!(
                matched.is_none(),
                "post-eviction lookup for {msg_id_str} must not match stale entry from < {final_cutoff}"
            );
        }
    }
}

#[test]
fn h22_evicted_hour_keyspaces_never_recreated_by_stale_writes() {
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    let dir = tempdir().unwrap();
    let db = fjall::Database::builder(dir.path()).open().unwrap();
    let store =
        Arc::new(StandaloneDlrStore::open_with_db(db.clone(), DlrConfig::default()).unwrap());
    let cid = Cid::new("smpp_01").unwrap();
    let current_hour = Arc::new(AtomicI64::new(500));
    let active_ops = Arc::new(AtomicUsize::new(0));

    let writer_threads = 4usize;
    let total_rounds = 150i64;
    let barrier = Arc::new(Barrier::new(writer_threads + 1));

    let mut handles = Vec::with_capacity(writer_threads + 1);
    for tid in 0..writer_threads {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let current_hour = Arc::clone(&current_hour);
        let active_ops = Arc::clone(&active_ops);
        let cid = cid.clone();
        handles.push(std::thread::spawn(move || {
            for round in 0..total_rounds {
                barrier.wait();
                let h = current_hour.load(Ordering::Acquire);
                for iter in 0..30 {
                    active_ops.fetch_add(1, Ordering::Release);
                    let key = DlrKey::new(cid.clone(), format!("STALE-{round}-{tid}-{iter}"));
                    let reg = DlrRegistration {
                        parent_msg_id: Uuid::now_v7(),
                        origin: sample_dlr_origin("smpp_01"),
                        expiry_secs: 3600,
                        cdr_meta: None,
                    };
                    store.on_submit_resp_at_hour(key, reg, h).unwrap();

                    let r_key = DlrKey::new(cid.clone(), format!("STALE-R-{round}-{tid}-{iter}"));
                    store
                        .on_receipt_at_time(
                            r_key,
                            sample_receipt(
                                &format!("STALE-R-{round}-{tid}-{iter}"),
                                "DELIVRD",
                                true,
                            ),
                            h * 3600 + 10,
                        )
                        .unwrap();
                }
                barrier.wait();
            }
        }));
    }

    {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let current_hour = Arc::clone(&current_hour);
        let active_ops = Arc::clone(&active_ops);
        let db = db.clone();
        let cid = cid.clone();
        handles.push(std::thread::spawn(move || {
            for round in 0..total_rounds {
                let h = 500 + round;
                // Pre-create `dlr_<h>` so writers immediately hit the fast path in `write_entry`.
                let seed_key = DlrKey::new(cid.clone(), format!("SEED-{round}"));
                let seed_reg = DlrRegistration {
                    parent_msg_id: Uuid::now_v7(),
                    origin: sample_dlr_origin("smpp_01"),
                    expiry_secs: 3600,
                    cdr_meta: None,
                };
                store.on_submit_resp_at_hour(seed_key, seed_reg, h).unwrap();

                current_hour.store(h, Ordering::Release);
                let target_ops = active_ops.load(Ordering::Acquire) + 8;
                barrier.wait();
                while active_ops.load(Ordering::Acquire) < target_ops {
                    std::hint::spin_loop();
                }
                store.evict_hours_before(h + 1).unwrap();
                barrier.wait();

                // After all writers and evictor finish round `h`, `dlr_<=h` must never exist.
                for name in db.list_keyspace_names() {
                    let s: &str = name.as_ref();
                    if let Some(suffix) = s.strip_prefix("dlr_")
                        && let Ok(hour) = suffix.parse::<i64>()
                    {
                        assert!(
                            hour > h,
                            "round {round}: stale hour keyspace {s} (<= {h}) must not exist or be resurrected after eviction"
                        );
                    }
                }
            }
        }));
    }

    for handle in handles {
        handle.join().expect("thread must not panic");
    }

    // Post-eviction write to an already-evicted hour must never recreate `dlr_500`.
    let post_key = DlrKey::new(cid, "POST-EVICT-500");
    let post_reg = DlrRegistration {
        parent_msg_id: Uuid::now_v7(),
        origin: sample_dlr_origin("smpp_01"),
        expiry_secs: 3600,
        cdr_meta: None,
    };
    store
        .on_submit_resp_at_hour(post_key, post_reg, 500)
        .unwrap();
    for name in db.list_keyspace_names() {
        let s: &str = name.as_ref();
        if let Some(suffix) = s.strip_prefix("dlr_")
            && let Ok(hour) = suffix.parse::<i64>()
        {
            assert!(
                hour >= 500 + total_rounds,
                "post-eviction write must never recreate stale hour keyspace {s}"
            );
        }
    }
}

#[test]
fn h22_eviction_leaves_no_stale_cache_entries() {
    use std::sync::{Arc, Barrier};

    let cid = Cid::new("smpp_01").unwrap();
    for round in 0..20i64 {
        let dir = tempdir().unwrap();
        let store = Arc::new(StandaloneDlrStore::open(dir.path(), DlrConfig::default()).unwrap());

        let target_key = DlrKey::new(cid.clone(), format!("CACHE-RACE-{round}"));
        let reg = DlrRegistration {
            parent_msg_id: Uuid::now_v7(),
            origin: sample_dlr_origin("smpp_01"),
            expiry_secs: 3600,
            cdr_meta: None,
        };
        store
            .on_submit_resp_at_hour(target_key.clone(), reg, 1000)
            .unwrap();

        // Populate 40 newer buckets and clear `moka` so `load_entry` must scan keyspaces
        // `1040..=1000` on disk.
        for h in 1001..=1040 {
            let dummy = DlrKey::new(cid.clone(), format!("DUMMY-{round}-{h}"));
            let dummy_reg = DlrRegistration {
                parent_msg_id: Uuid::now_v7(),
                origin: sample_dlr_origin("smpp_01"),
                expiry_secs: 3600,
                cdr_meta: None,
            };
            store.on_submit_resp_at_hour(dummy, dummy_reg, h).unwrap();
        }
        store.clear_cache_for_test();
        assert!(store.min_cached_hour_bucket().is_none());

        let barrier = Arc::new(Barrier::new(2));
        let s1 = Arc::clone(&store);
        let b1 = Arc::clone(&barrier);
        let k1 = target_key.clone();
        let reader = std::thread::spawn(move || {
            b1.wait();
            s1.on_receipt_at_time(
                k1,
                sample_receipt("CACHE-RACE", "ACCEPTD", false),
                1040 * 3600 + 10,
            )
            .unwrap();
        });

        let s2 = Arc::clone(&store);
        let b2 = Arc::clone(&barrier);
        let evictor = std::thread::spawn(move || {
            b2.wait();
            std::thread::sleep(Duration::from_micros(30));
            s2.evict_hours_before(1041).unwrap();
        });

        reader.join().unwrap();
        evictor.join().unwrap();

        if let Some(min_cached) = store.min_cached_hour_bucket() {
            assert!(
                min_cached >= 1041,
                "round {round}: stale cache entry from hour {min_cached} (< 1041) survived eviction"
            );
        }
    }
}

struct EphemeralPg {
    pool: sqlx::PgPool,
    container_name: Option<String>,
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        if let Some(name) = &self.container_name {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", name])
                .output();
        }
    }
}

async fn connect_test_pg() -> Option<EphemeralPg> {
    if let Ok(url) = std::env::var("SMSG_TEST_POSTGRES_URL") {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .connect(&url)
            .await
            .expect("connect to SMSG_TEST_POSTGRES_URL");
        return Some(EphemeralPg {
            pool,
            container_name: None,
        });
    }

    let docker_ok = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker_ok {
        return None;
    }

    let id = Uuid::now_v7().simple().to_string();
    let name = format!("smsg-store-test-pg-{id}");
    let out = std::process::Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &name,
            "--tmpfs",
            "/var/lib/postgresql/data",
            "-p",
            "127.0.0.1:0:5432",
            "-e",
            "POSTGRES_USER=smsg",
            "-e",
            "POSTGRES_PASSWORD=smsg",
            "-e",
            "POSTGRES_DB=smsg",
            "postgres:17-alpine",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }

    let mut guard = EphemeralPg {
        pool: sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://smsg:smsg@127.0.0.1:1/smsg")
            .expect("valid lazy pg url"),
        container_name: Some(name.clone()),
    };

    let port_out = std::process::Command::new("docker")
        .args(["port", &name, "5432/tcp"])
        .output()
        .expect("docker port");
    assert!(
        port_out.status.success(),
        "docker port failed: {}",
        String::from_utf8_lossy(&port_out.stderr)
    );
    let port_stdout = String::from_utf8_lossy(&port_out.stdout);
    let port_str = port_stdout
        .lines()
        .next()
        .expect("docker port line")
        .trim()
        .rsplit(':')
        .next()
        .expect("host port");
    let port: u16 = port_str.parse().expect("parse host port");
    let url = format!("postgres://smsg:smsg@127.0.0.1:{port}/smsg");

    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(pool) = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(2))
            .connect(&url)
            .await
            && sqlx::query_scalar::<_, i32>("SELECT 1")
                .fetch_one(&pool)
                .await
                .is_ok()
        {
            guard.pool = pool;
            return Some(guard);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for ephemeral postgres container {name} on port {port}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn pg_quota_tuple(pool: &sqlx::PgPool, uid: &str) -> (Option<i64>, i64, Option<i64>) {
    sqlx::query_as(
        "SELECT balance_micros, escrowed_balance, sms_count
         FROM user_quotas
         WHERE uid = $1",
    )
    .bind(uid)
    .fetch_one(pool)
    .await
    .expect("fetch user_quotas row")
}

#[tokio::test]
async fn c3_cluster_ledger_live_pg_reconciliation_and_negative_refunds() {
    use crate::ClusterLedger;

    let Some(pg) = connect_test_pg().await else {
        return;
    };
    let pool = pg.pool.clone();
    let suffix = Uuid::now_v7().simple().to_string();
    let tag = &suffix[suffix.len() - 6..];

    let ledger = ClusterLedger::new(
        pool.clone(),
        CompactString::from(format!("c3-node-a-{tag}")),
        Money::from_micros(1_000_000),
        Duration::from_secs(30),
    )
    .await
    .expect("init ClusterLedger");

    // 1a. return_existing_local_lease_tx reconciles positive unflushed spend + escrow when lease row is missing.
    let uid_ret_pos = Uid::new(format!("c3rp_{tag}")).unwrap();
    let initial_10m = MtQuotas {
        balance: Some(Money::from_micros(10_000_000)),
        submit_sm_count: Some(5_000),
        ..Default::default()
    };
    ledger
        .ensure_user(&uid_ret_pos, &initial_10m)
        .await
        .unwrap();
    let spec_early = ChargeSpec {
        required_balance: Money::from_micros(100_000),
        early_charge: Money::from_micros(100_000),
        late_charge: Money::ZERO,
        sms_count: 1,
        parts: 1,
    };
    let _r1 = ledger
        .charge_slow(&uid_ret_pos, &spec_early)
        .await
        .unwrap()
        .unwrap();
    let spec_split = ChargeSpec {
        required_balance: Money::from_micros(300_000),
        early_charge: Money::from_micros(100_000),
        late_charge: Money::from_micros(200_000),
        sms_count: 1,
        parts: 1,
    };
    let FastCharge::Reserved(_r2) = ledger.try_charge_fast(&uid_ret_pos, &spec_split) else {
        panic!("expected local fast reserve");
    };

    // Simulate remote reaper reclaiming the lease before local node flushed `r2`.
    sqlx::query(
        "UPDATE credit_leases SET expires_at = now() - INTERVAL '10 seconds' WHERE uid = $1",
    )
    .bind(uid_ret_pos.as_str())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(ledger.reap_expired_leases().await.unwrap(), 1);

    // Local return sees `row.is_none()` and must reconcile `delta_bal=100_000, delta_escrow=200_000, delta_sms=1`.
    ledger.sync_user(&uid_ret_pos, &initial_10m).await.unwrap();
    assert_eq!(
        pg_quota_tuple(&pool, uid_ret_pos.as_str()).await,
        (Some(9_800_000), 200_000, Some(4_998)),
        "return_existing_local_lease_tx(row.is_none()) must reconcile unflushed spend and escrow"
    );

    // 1b. return_existing_local_lease_tx reconciles negative post-flush abort_charge delta when lease row is missing.
    let uid_ret_neg = Uid::new(format!("c3rn_{tag}")).unwrap();
    ledger
        .ensure_user(&uid_ret_neg, &initial_10m)
        .await
        .unwrap();
    let _r1 = ledger
        .charge_slow(&uid_ret_neg, &spec_early)
        .await
        .unwrap()
        .unwrap();
    let FastCharge::Reserved(r2) = ledger.try_charge_fast(&uid_ret_neg, &spec_split) else {
        panic!("expected local fast reserve");
    };
    ledger.flush_and_renew_leases().await.unwrap();
    ledger.abort_charge(r2).await.unwrap();

    sqlx::query(
        "UPDATE credit_leases SET expires_at = now() - INTERVAL '10 seconds' WHERE uid = $1",
    )
    .bind(uid_ret_neg.as_str())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(ledger.reap_expired_leases().await.unwrap(), 1);

    ledger.sync_user(&uid_ret_neg, &initial_10m).await.unwrap();
    assert_eq!(
        pg_quota_tuple(&pool, uid_ret_neg.as_str()).await,
        (Some(9_900_000), 0, Some(4_999)),
        "return_existing_local_lease_tx(row.is_none()) must credit back negative post-flush abort_charge deltas"
    );

    // 2a. flush_and_renew_leases (rows_affected == 0) reconciles positive unflushed spend without GREATEST(0, ...) forgiveness.
    let uid_flush_pos = Uid::new(format!("c3fp_{tag}")).unwrap();
    let initial_2m = MtQuotas {
        balance: Some(Money::from_micros(2_000_000)),
        submit_sm_count: Some(2_000),
        ..Default::default()
    };
    ledger
        .ensure_user(&uid_flush_pos, &initial_2m)
        .await
        .unwrap();
    let _r1 = ledger
        .charge_slow(&uid_flush_pos, &spec_early)
        .await
        .unwrap()
        .unwrap();
    let FastCharge::Reserved(_r2) = ledger.try_charge_fast(&uid_flush_pos, &spec_split) else {
        panic!("expected local fast reserve");
    };

    // Delete Node A's lease and simulate Peer B leasing the remaining user_quotas down to 0/0.
    sqlx::query("DELETE FROM credit_leases WHERE uid = $1")
        .bind(uid_flush_pos.as_str())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE user_quotas SET balance_micros = 0, sms_count = 0 WHERE uid = $1")
        .bind(uid_flush_pos.as_str())
        .execute(&pool)
        .await
        .unwrap();

    ledger.flush_and_renew_leases().await.unwrap();
    assert_eq!(
        pg_quota_tuple(&pool, uid_flush_pos.as_str()).await,
        (Some(-100_000), 200_000, Some(-1)),
        "flush_and_renew_leases(rows_affected==0) must debit unflushed spend without GREATEST(0, ...) clamping"
    );
    let q_flush_pos = ledger.get_quotas(&uid_flush_pos).unwrap();
    assert_eq!(
        q_flush_pos.submit_sm_count,
        Some(0),
        "negative PG sms_count must decode to Some(0), never None (unlimited)"
    );

    // 2b. flush_and_renew_leases (rows_affected == 0) reconciles negative post-flush abort_charge deltas (both with and without escrow).
    let uid_flush_neg = Uid::new(format!("c3fn_{tag}")).unwrap();
    ledger
        .ensure_user(&uid_flush_neg, &initial_10m)
        .await
        .unwrap();
    let _r1 = ledger
        .charge_slow(&uid_flush_neg, &spec_early)
        .await
        .unwrap()
        .unwrap();
    let FastCharge::Reserved(r_abort_early_only) =
        ledger.try_charge_fast(&uid_flush_neg, &spec_early)
    else {
        panic!("expected local fast reserve");
    };
    ledger.flush_and_renew_leases().await.unwrap();
    ledger.abort_charge(r_abort_early_only).await.unwrap();

    sqlx::query(
        "UPDATE credit_leases SET expires_at = now() - INTERVAL '10 seconds' WHERE uid = $1",
    )
    .bind(uid_flush_neg.as_str())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(ledger.reap_expired_leases().await.unwrap(), 1);

    ledger.flush_and_renew_leases().await.unwrap();
    assert_eq!(
        pg_quota_tuple(&pool, uid_flush_neg.as_str()).await,
        (Some(9_900_000), 0, Some(4_999)),
        "flush_and_renew_leases(rows_affected==0) must credit back negative abort_charge deltas even when escrow == 0"
    );

    // 2c. PendingLeaseClear rollback safety: if PG errors during rows_affected == 0 reconciliation, local lease and unflushed spend survive and succeed on retry.
    let uid_flush_err = Uid::new(format!("c3fe_{tag}")).unwrap();
    ledger
        .ensure_user(&uid_flush_err, &initial_10m)
        .await
        .unwrap();
    let _r1 = ledger
        .charge_slow(&uid_flush_err, &spec_early)
        .await
        .unwrap()
        .unwrap();
    let FastCharge::Reserved(_r2) = ledger.try_charge_fast(&uid_flush_err, &spec_split) else {
        panic!("expected local fast reserve");
    };
    sqlx::query(
        "UPDATE credit_leases SET expires_at = now() - INTERVAL '10 seconds' WHERE uid = $1",
    )
    .bind(uid_flush_err.as_str())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(ledger.reap_expired_leases().await.unwrap(), 1);

    let trig_fn = format!("fail_user_quotas_{suffix}");
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION {trig_fn}() RETURNS trigger AS $$
         BEGIN
             IF NEW.uid = '{}' THEN
                 RAISE EXCEPTION 'injected pg failure';
             END IF;
             RETURN NEW;
         END;
         $$ LANGUAGE plpgsql",
        uid_flush_err.as_str()
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "CREATE TRIGGER trg_{trig_fn} BEFORE UPDATE ON user_quotas
         FOR EACH ROW EXECUTE FUNCTION {trig_fn}()"
    ))
    .execute(&pool)
    .await
    .unwrap();

    assert!(
        ledger.flush_and_renew_leases().await.is_err(),
        "injected trigger must fail flush_and_renew_leases"
    );

    sqlx::query(&format!("DROP TRIGGER trg_{trig_fn} ON user_quotas"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("DROP FUNCTION {trig_fn}()"))
        .execute(&pool)
        .await
        .unwrap();

    // Retry must succeed and apply the preserved delta without dropping or orphaning it.
    ledger.flush_and_renew_leases().await.unwrap();
    assert_eq!(
        pg_quota_tuple(&pool, uid_flush_err.as_str()).await,
        (Some(9_800_000), 200_000, Some(4_998)),
        "retry after PG error in flush_and_renew_leases must reconcile preserved unflushed spend"
    );

    // 3. Overspent lease (spent > granted) debits user_quotas without .max(0) clamping across reap/release/return/apply_quota_change.
    let uid_over_reap = Uid::new(format!("c3or_{tag}")).unwrap();
    ledger
        .ensure_user(
            &uid_over_reap,
            &MtQuotas {
                balance: Some(Money::from_micros(500_000)),
                submit_sm_count: Some(10),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO credit_leases (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
         VALUES ($1, 'peer-x', $2, 100000, 350000, 10, 15, now() - INTERVAL '10 seconds')",
    )
    .bind(Uuid::now_v7())
    .bind(uid_over_reap.as_str())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(ledger.reap_expired_leases().await.unwrap(), 1);
    assert_eq!(
        pg_quota_tuple(&pool, uid_over_reap.as_str()).await,
        (Some(250_000), 0, Some(5)),
        "reap_expired_leases must debit overspent lease (granted - spent < 0)"
    );

    // 3b. release_all_leases orphan overspent row debits user_quotas.
    let uid_over_rel = Uid::new(format!("c3ol_{tag}")).unwrap();
    ledger
        .ensure_user(
            &uid_over_rel,
            &MtQuotas {
                balance: Some(Money::from_micros(500_000)),
                submit_sm_count: Some(10),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO credit_leases (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
         VALUES ($1, $2, $3, 100000, 350000, 10, 15, now() + INTERVAL '60 seconds')",
    )
    .bind(Uuid::now_v7())
    .bind(format!("c3-node-a-{tag}"))
    .bind(uid_over_rel.as_str())
    .execute(&pool)
    .await
    .unwrap();
    ledger.release_all_leases().await.unwrap();
    assert_eq!(
        pg_quota_tuple(&pool, uid_over_rel.as_str()).await,
        (Some(250_000), 0, Some(5)),
        "release_all_leases must debit overspent orphan lease (granted - spent < 0)"
    );

    // 3c. return_existing_local_lease_tx overspent local lease debits user_quotas.
    let uid_over_local = Uid::new(format!("c3oi_{tag}")).unwrap();
    ledger
        .ensure_user(&uid_over_local, &initial_10m)
        .await
        .unwrap();
    let _r1 = ledger
        .charge_slow(&uid_over_local, &spec_early)
        .await
        .unwrap()
        .unwrap();
    let FastCharge::Reserved(_r2) = ledger.try_charge_fast(&uid_over_local, &spec_early) else {
        panic!("expected local fast reserve");
    };
    // Shrink granted_balance/granted_sms in PG below spent+unflushed to simulate an overspent lease row.
    sqlx::query("UPDATE credit_leases SET granted_balance = 50000, granted_sms = 1 WHERE uid = $1")
        .bind(uid_over_local.as_str())
        .execute(&pool)
        .await
        .unwrap();
    ledger
        .sync_user(&uid_over_local, &initial_10m)
        .await
        .unwrap();
    // user_quotas was 9_000_000 bal, 4_000 sms. Lease had granted=(50_000, 1), spent+delta=(200_000, 2) -> refund=(-150_000, -1).
    assert_eq!(
        pg_quota_tuple(&pool, uid_over_local.as_str()).await,
        (Some(8_850_000), 0, Some(3_999)),
        "return_existing_local_lease_tx must debit overspent local lease"
    );

    // 3d. apply_quota_change revokes peer lease without .max(0) clamping on non-overridden dimensions.
    let uid_over_peer = Uid::new(format!("c3op_{tag}")).unwrap();
    ledger
        .ensure_user(
            &uid_over_peer,
            &MtQuotas {
                balance: Some(Money::from_micros(500_000)),
                submit_sm_count: Some(10),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO credit_leases (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
         VALUES ($1, 'peer-b', $2, 100000, 350000, 10, 15, now() + INTERVAL '60 seconds')",
    )
    .bind(Uuid::now_v7())
    .bind(uid_over_peer.as_str())
    .execute(&pool)
    .await
    .unwrap();
    let after_set_bal = ledger
        .apply_quota_change(
            &uid_over_peer,
            QuotaOp::SetBalance(Some(Money::from_micros(900_000))),
        )
        .await
        .unwrap();
    assert_eq!(after_set_bal.submit_sm_count, Some(5));
    assert_eq!(
        pg_quota_tuple(&pool, uid_over_peer.as_str()).await,
        (Some(900_000), 0, Some(5))
    );

    sqlx::query(
        "INSERT INTO credit_leases (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
         VALUES ($1, 'peer-b', $2, 100000, 350000, 10, 15, now() + INTERVAL '60 seconds')",
    )
    .bind(Uuid::now_v7())
    .bind(uid_over_peer.as_str())
    .execute(&pool)
    .await
    .unwrap();
    let after_set_sms = ledger
        .apply_quota_change(&uid_over_peer, QuotaOp::SetSmsCount(Some(100)))
        .await
        .unwrap();
    assert_eq!(after_set_sms.balance, Some(Money::from_micros(650_000)));
    assert_eq!(
        pg_quota_tuple(&pool, uid_over_peer.as_str()).await,
        (Some(650_000), 0, Some(100))
    );

    // 4. Negative sms_count decoding & signed overdraft carry-forward in apply_quota_change.
    let uid_neg_sms = Uid::new(format!("c3ns_{tag}")).unwrap();
    sqlx::query(
        "INSERT INTO user_quotas (uid, balance_micros, sms_count, early_percent, http_throughput, smpps_throughput, escrowed_balance)
         VALUES ($1, 1000000, -3, 100, NULL, NULL, 0)",
    )
    .bind(uid_neg_sms.as_str())
    .execute(&pool)
    .await
    .unwrap();

    ledger
        .sync_user(
            &uid_neg_sms,
            &MtQuotas {
                balance: Some(Money::from_micros(1_000_000)),
                submit_sm_count: Some(10),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        ledger.get_quotas(&uid_neg_sms).unwrap().submit_sm_count,
        Some(0),
        "negative PG sms_count must decode to Some(0), never None"
    );
    let deny = ledger.charge_slow(&uid_neg_sms, &spec_early).await.unwrap();
    assert!(
        deny.is_err(),
        "negative PG sms_count must deny charge_slow, not treat as unlimited"
    );

    // Non-SMS QuotaOps must preserve raw negative sms_count = -3 untouched in PG.
    for op in [
        QuotaOp::AdjustBalance(Money::from_micros(500_000)),
        QuotaOp::SetEarlyPercent(Some(50)),
        QuotaOp::SetHttpThroughput(Some(25.0)),
        QuotaOp::SetSmppsThroughput(Some(10.0)),
    ] {
        let q = ledger.apply_quota_change(&uid_neg_sms, op).await.unwrap();
        assert_eq!(q.submit_sm_count, Some(0));
        assert_eq!(
            pg_quota_tuple(&pool, uid_neg_sms.as_str()).await.2,
            Some(-3)
        );
    }

    // Negative AdjustSmsCount on an already-negative overdraft preserves -3 without inventing or forgiving debt.
    let q_neg_adj = ledger
        .apply_quota_change(&uid_neg_sms, QuotaOp::AdjustSmsCount(-2))
        .await
        .unwrap();
    assert_eq!(q_neg_adj.submit_sm_count, Some(0));
    assert_eq!(
        pg_quota_tuple(&pool, uid_neg_sms.as_str()).await.2,
        Some(-3)
    );

    // Positive AdjustSmsCount carries negative overdraft forward: -3 + 2 = -1, then -1 + 5 = 4.
    let q_topup1 = ledger
        .apply_quota_change(&uid_neg_sms, QuotaOp::AdjustSmsCount(2))
        .await
        .unwrap();
    assert_eq!(q_topup1.submit_sm_count, Some(0));
    assert_eq!(
        pg_quota_tuple(&pool, uid_neg_sms.as_str()).await.2,
        Some(-1)
    );

    let q_topup2 = ledger
        .apply_quota_change(&uid_neg_sms, QuotaOp::AdjustSmsCount(5))
        .await
        .unwrap();
    assert_eq!(q_topup2.submit_sm_count, Some(4));
    assert_eq!(pg_quota_tuple(&pool, uid_neg_sms.as_str()).await.2, Some(4));

    // Negative AdjustSmsCount on positive balance floors at 0.
    let q_sub = ledger
        .apply_quota_change(&uid_neg_sms, QuotaOp::AdjustSmsCount(-10))
        .await
        .unwrap();
    assert_eq!(q_sub.submit_sm_count, Some(0));
    assert_eq!(pg_quota_tuple(&pool, uid_neg_sms.as_str()).await.2, Some(0));

    // SetSmsCount(Some(7)) and SetSmsCount(None).
    let q_set = ledger
        .apply_quota_change(&uid_neg_sms, QuotaOp::SetSmsCount(Some(7)))
        .await
        .unwrap();
    assert_eq!(q_set.submit_sm_count, Some(7));
    let q_unlim = ledger
        .apply_quota_change(&uid_neg_sms, QuotaOp::SetSmsCount(None))
        .await
        .unwrap();
    assert_eq!(q_unlim.submit_sm_count, None);

    // 5. Missing lease with zero unflushed deltas clears local lease cleanly without altering user_quotas.
    let uid_zero_missing = Uid::new(format!("c3zm_{tag}")).unwrap();
    ledger
        .ensure_user(&uid_zero_missing, &initial_10m)
        .await
        .unwrap();
    let _r1 = ledger
        .charge_slow(&uid_zero_missing, &spec_early)
        .await
        .unwrap()
        .unwrap();
    sqlx::query(
        "UPDATE credit_leases SET expires_at = now() - INTERVAL '10 seconds' WHERE uid = $1",
    )
    .bind(uid_zero_missing.as_str())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(ledger.reap_expired_leases().await.unwrap(), 1);
    ledger.flush_and_renew_leases().await.unwrap();
    assert_eq!(
        pg_quota_tuple(&pool, uid_zero_missing.as_str()).await,
        (Some(9_900_000), 0, Some(4_999)),
        "missing lease with zero unflushed deltas must clear cleanly without modifying user_quotas"
    );
}

#[test]
fn c3_decode_and_compute_pg_sms_count_unit() {
    use crate::cluster::ledger::{compute_next_pg_sms_count, decode_pg_sms_count};

    assert_eq!(decode_pg_sms_count(-5), 0);
    assert_eq!(decode_pg_sms_count(i64::MIN), 0);
    assert_eq!(decode_pg_sms_count(0), 0);
    assert_eq!(decode_pg_sms_count(42), 42);

    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::SetSmsCount(None)),
        None
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::SetSmsCount(Some(5))),
        Some(5)
    );
    assert_eq!(
        compute_next_pg_sms_count(None, &QuotaOp::SetSmsCount(Some(5))),
        Some(5)
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::AdjustSmsCount(5)),
        Some(2)
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::AdjustSmsCount(2)),
        Some(-1)
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(10), &QuotaOp::AdjustSmsCount(5)),
        Some(15)
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::AdjustSmsCount(-2)),
        Some(-3)
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(4), &QuotaOp::AdjustSmsCount(-10)),
        Some(0)
    );
    assert_eq!(
        compute_next_pg_sms_count(None, &QuotaOp::AdjustSmsCount(5)),
        None
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::AdjustBalance(Money::from_micros(100))),
        Some(-3)
    );
    assert_eq!(
        compute_next_pg_sms_count(
            Some(-3),
            &QuotaOp::SetBalance(Some(Money::from_micros(100)))
        ),
        Some(-3)
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::SetEarlyPercent(Some(50))),
        Some(-3)
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::SetHttpThroughput(Some(10.0))),
        Some(-3)
    );
    assert_eq!(
        compute_next_pg_sms_count(Some(-3), &QuotaOp::SetSmppsThroughput(Some(10.0))),
        Some(-3)
    );
}

#[tokio::test]
async fn h23_pg_migration_0004_and_negative_adjust_revokes_peer_leases() {
    use crate::ClusterLedger;

    let Some(pg) = connect_test_pg().await else {
        return;
    };
    let pool = pg.pool.clone();
    let suffix = Uuid::now_v7().simple().to_string();
    let tag = &suffix[suffix.len() - 6..];

    let admin = ClusterLedger::new(
        pool.clone(),
        CompactString::from(format!("h23-admin-{tag}")),
        Money::from_micros(1_000_000),
        Duration::from_secs(30),
    )
    .await
    .expect("init admin ClusterLedger");

    // 1. Migration 0004_credit_leases_uid_index.sql must create idx_credit_leases_uid on credit_leases(uid).
    let idx_def: Option<String> = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes
         WHERE tablename = 'credit_leases' AND indexname = 'idx_credit_leases_uid'",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert!(
        idx_def
            .as_deref()
            .is_some_and(|d| d.contains("credit_leases") && d.contains("(uid)")),
        "expected idx_credit_leases_uid index on credit_leases(uid), got: {idx_def:?}"
    );

    // 2. Peer B holds 1000 leased SMS while user_quotas.sms_count == 0; Admin calls AdjustSmsCount(-500).
    let uid_sms = Uid::new(format!("h23s_{tag}")).unwrap();
    admin
        .ensure_user(
            &uid_sms,
            &MtQuotas {
                balance: None,
                submit_sm_count: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let peer_b = ClusterLedger::new(
        pool.clone(),
        CompactString::from(format!("h23-peer-b-{tag}")),
        Money::from_micros(1_000_000),
        Duration::from_secs(30),
    )
    .await
    .expect("init peer B ClusterLedger");

    // Seed a 1000-SMS lease held by Peer B (user_quotas.sms_count == 0).
    let peer_lease_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO credit_leases
            (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
         VALUES ($1, $2, $3, 0, 0, 1000, 0, now() + INTERVAL '30 seconds')",
    )
    .bind(peer_lease_id)
    .bind(format!("h23-peer-b-{tag}"))
    .bind(uid_sms.as_str())
    .execute(&pool)
    .await
    .unwrap();

    let after_neg_sms = admin
        .apply_quota_change(&uid_sms, QuotaOp::AdjustSmsCount(-500))
        .await
        .unwrap();
    assert_eq!(
        after_neg_sms.submit_sm_count,
        Some(500),
        "AdjustSmsCount(-500) must revoke Peer B's 1000-SMS lease and reduce total SMS to 500"
    );
    assert_eq!(
        pg_quota_tuple(&pool, uid_sms.as_str()).await.2,
        Some(500),
        "user_quotas.sms_count must equal 500 after revoking peer lease and applying -500"
    );
    let remaining_leases: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM credit_leases WHERE uid = $1")
            .bind(uid_sms.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        remaining_leases, 0,
        "peer lease must be deleted on negative AdjustSmsCount"
    );

    // Positive AdjustSmsCount must NOT revoke peer leases.
    sqlx::query(
        "INSERT INTO credit_leases
            (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
         VALUES ($1, $2, $3, 0, 0, 200, 0, now() + INTERVAL '30 seconds')",
    )
    .bind(Uuid::now_v7())
    .bind(format!("h23-peer-b-{tag}"))
    .bind(uid_sms.as_str())
    .execute(&pool)
    .await
    .unwrap();
    let after_pos_sms = admin
        .apply_quota_change(&uid_sms, QuotaOp::AdjustSmsCount(100))
        .await
        .unwrap();
    assert_eq!(after_pos_sms.submit_sm_count, Some(800));
    let kept_leases: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM credit_leases WHERE uid = $1")
        .bind(uid_sms.as_str())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        kept_leases, 1,
        "positive AdjustSmsCount must preserve existing peer leases"
    );

    // 3. Negative AdjustBalance revokes peer leases (returning both unspent balance and unspent SMS).
    let uid_bal = Uid::new(format!("h23b_{tag}")).unwrap();
    admin
        .ensure_user(
            &uid_bal,
            &MtQuotas {
                balance: Some(Money::ZERO),
                submit_sm_count: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO credit_leases
            (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
         VALUES ($1, $2, $3, 5000000, 1000000, 1000, 10, now() + INTERVAL '30 seconds')",
    )
    .bind(Uuid::now_v7())
    .bind(format!("h23-peer-b-{tag}"))
    .bind(uid_bal.as_str())
    .execute(&pool)
    .await
    .unwrap();

    let after_neg_bal = admin
        .apply_quota_change(
            &uid_bal,
            QuotaOp::AdjustBalance(Money::from_micros(-2_000_000)),
        )
        .await
        .unwrap();
    assert_eq!(
        after_neg_bal.balance,
        Some(Money::from_micros(2_000_000)),
        "negative AdjustBalance must return unspent peer lease balance before subtracting"
    );
    assert_eq!(
        after_neg_bal.submit_sm_count,
        Some(990),
        "negative AdjustBalance must preserve unspent peer lease SMS when revoking lease"
    );
    assert_eq!(
        pg_quota_tuple(&pool, uid_bal.as_str()).await,
        (Some(2_000_000), 0, Some(990))
    );
    let bal_leases: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM credit_leases WHERE uid = $1")
        .bind(uid_bal.as_str())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(bal_leases, 0);

    // Ensure peer_b stays alive until end of test (and verify release_all_leases succeeds cleanly).
    peer_b.release_all_leases().await.unwrap();
}

#[test]
fn h23_pg_migration_0004_defines_credit_leases_uid_index() {
    let initial_sql = include_str!("../migrations/postgres/0001_initial.sql");
    assert!(
        initial_sql.contains("CREATE TABLE IF NOT EXISTS credit_leases"),
        "0001_initial.sql must define credit_leases table"
    );

    let migration_0004 = include_str!("../migrations/postgres/0004_credit_leases_uid_index.sql");
    let normalized = migration_0004
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    assert!(
        normalized
            .contains("create index if not exists idx_credit_leases_uid on credit_leases (uid)")
            || normalized.contains("create index idx_credit_leases_uid on credit_leases (uid)"),
        "0004 migration must create idx_credit_leases_uid on credit_leases (uid), got: {migration_0004}"
    );
}

#[test]
fn h23_peer_lease_revocation_predicates_unit() {
    use crate::cluster::ledger::{peer_lease_refund_amounts, should_revoke_peer_leases};

    assert!(should_revoke_peer_leases(&QuotaOp::SetBalance(None)));
    assert!(should_revoke_peer_leases(&QuotaOp::SetBalance(Some(
        Money::from_micros(500)
    ))));
    assert!(should_revoke_peer_leases(&QuotaOp::SetSmsCount(None)));
    assert!(should_revoke_peer_leases(&QuotaOp::SetSmsCount(Some(10))));
    assert!(should_revoke_peer_leases(&QuotaOp::AdjustSmsCount(-1)));
    assert!(should_revoke_peer_leases(&QuotaOp::AdjustSmsCount(-500)));
    assert!(!should_revoke_peer_leases(&QuotaOp::AdjustSmsCount(0)));
    assert!(!should_revoke_peer_leases(&QuotaOp::AdjustSmsCount(100)));
    assert!(should_revoke_peer_leases(&QuotaOp::AdjustBalance(
        Money::from_micros(-1)
    )));
    assert!(!should_revoke_peer_leases(&QuotaOp::AdjustBalance(
        Money::ZERO
    )));
    assert!(!should_revoke_peer_leases(&QuotaOp::AdjustBalance(
        Money::from_micros(100)
    )));
    assert!(!should_revoke_peer_leases(&QuotaOp::SetEarlyPercent(Some(
        50
    ))));
    assert!(!should_revoke_peer_leases(&QuotaOp::SetHttpThroughput(
        Some(10.0)
    )));
    assert!(!should_revoke_peer_leases(&QuotaOp::SetSmppsThroughput(
        Some(10.0)
    )));

    assert_eq!(
        peer_lease_refund_amounts(&QuotaOp::SetBalance(Some(Money::ZERO)), 500, 100, 20, 5),
        (0, 15)
    );
    assert_eq!(
        peer_lease_refund_amounts(&QuotaOp::SetSmsCount(Some(0)), 500, 100, 20, 5),
        (400, 0)
    );
    assert_eq!(
        peer_lease_refund_amounts(&QuotaOp::AdjustSmsCount(-500), 500, 100, 20, 5),
        (400, 15)
    );
    assert_eq!(
        peer_lease_refund_amounts(
            &QuotaOp::AdjustBalance(Money::from_micros(-100)),
            100,
            350,
            10,
            15
        ),
        (-250, -5)
    );
}

#[tokio::test]
async fn h23_cluster_ledger_concurrent_pg_ops_zero_deadlocks() {
    use crate::ClusterLedger;
    use std::sync::Arc;

    let Some(pg) = connect_test_pg().await else {
        return;
    };
    let pool = pg.pool.clone();
    let suffix = Uuid::now_v7().simple().to_string();
    let tag = &suffix[suffix.len() - 6..];

    let node_a = Arc::new(
        ClusterLedger::new(
            pool.clone(),
            CompactString::from(format!("h23-ca-{tag}")),
            Money::from_micros(500_000),
            Duration::from_secs(1),
        )
        .await
        .expect("init node_a"),
    );
    let node_b = Arc::new(
        ClusterLedger::new(
            pool.clone(),
            CompactString::from(format!("h23-cb-{tag}")),
            Money::from_micros(500_000),
            Duration::from_secs(1),
        )
        .await
        .expect("init node_b"),
    );

    let uids: Vec<Uid> = (0..4)
        .map(|i| Uid::new(format!("h23cu{i}_{tag}")).unwrap())
        .collect();
    let initial = MtQuotas {
        balance: Some(Money::from_micros(100_000_000)),
        submit_sm_count: Some(100_000),
        ..Default::default()
    };
    for uid in &uids {
        node_a.ensure_user(uid, &initial).await.unwrap();
        node_b.sync_user(uid, &initial).await.unwrap();
    }

    let spec = ChargeSpec {
        required_balance: Money::from_micros(15_000),
        early_charge: Money::from_micros(10_000),
        late_charge: Money::from_micros(5_000),
        sms_count: 1,
        parts: 1,
    };

    let mut set = tokio::task::JoinSet::new();

    // Concurrent charge + flush on node_a and node_b (one forward, one reverse uid order).
    for (ledger, reverse) in [(Arc::clone(&node_a), false), (Arc::clone(&node_b), true)] {
        let uids_c = uids.clone();
        set.spawn(async move {
            for round in 0..20 {
                let iter: Box<dyn Iterator<Item = &Uid> + Send> = if reverse {
                    Box::new(uids_c.iter().rev())
                } else {
                    Box::new(uids_c.iter())
                };
                for uid in iter {
                    let _ = ledger
                        .charge_slow(uid, &spec)
                        .await
                        .expect("charge_slow must not deadlock");
                }
                if round % 2 == 0 {
                    ledger
                        .flush_and_renew_leases()
                        .await
                        .expect("flush_and_renew_leases must not deadlock");
                } else {
                    ledger
                        .release_all_leases()
                        .await
                        .expect("release_all_leases must not deadlock");
                }
            }
        });
    }

    // Concurrent reaper forcing short-lived expiry races.
    {
        let ledger = Arc::clone(&node_a);
        let pool_c = pool.clone();
        let uids_c = uids.clone();
        set.spawn(async move {
            for _ in 0..20 {
                let _ = sqlx::query(
                    "UPDATE credit_leases
                     SET expires_at = now() - INTERVAL '1 second'
                     WHERE uid = ANY($1)",
                )
                .bind(
                    uids_c
                        .iter()
                        .map(|u| u.as_str().to_owned())
                        .collect::<Vec<_>>(),
                )
                .execute(&pool_c)
                .await;
                ledger
                    .reap_expired_leases()
                    .await
                    .expect("reap_expired_leases must not deadlock");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
    }

    // Concurrent admin quota changes (including SetBalance / AdjustSmsCount / AdjustBalance) in reverse order.
    {
        let ledger = Arc::clone(&node_b);
        let uids_c = uids.clone();
        set.spawn(async move {
            for round in 0..20 {
                for uid in uids_c.iter().rev() {
                    let op = match round % 6 {
                        0 => QuotaOp::AdjustSmsCount(-1),
                        1 => QuotaOp::AdjustBalance(Money::from_micros(-1_000)),
                        2 => QuotaOp::AdjustSmsCount(5),
                        3 => QuotaOp::SetSmsCount(Some(100_000)),
                        4 => QuotaOp::SetBalance(Some(Money::from_micros(100_000_000))),
                        _ => QuotaOp::SetEarlyPercent(Some(50)),
                    };
                    ledger
                        .apply_quota_change(uid, op)
                        .await
                        .expect("apply_quota_change must not deadlock");
                }
            }
        });
    }

    while let Some(res) = set.join_next().await {
        res.expect("concurrent PG ledger task panicked");
    }
}

#[tokio::test]
async fn h16_standalone_peek_dlq_and_replay_with_options() {
    use crate::{AnyMessageLog, ChargeToken, DlqReplayMeta, ReplayDlqOptions};
    use std::sync::Arc;

    let dir = tempdir().unwrap();
    let cid = Cid::new("smpp_01").unwrap();
    let key = PartitionKey::new(cid.clone(), 0);
    let orig_parent_billed = Uuid::now_v7();
    let orig_parent_comp = Uuid::now_v7();

    let two_hours_ago = Utc::now() - ChronoDuration::hours(2);
    let mut part_billed = sample_part("smpp_01", 0, orig_parent_billed, 1);
    part_billed.created_at = two_hours_ago;
    part_billed.expires_at = Some(two_hours_ago + ChronoDuration::hours(1));

    let mut part_comp = sample_part("smpp_01", 0, orig_parent_comp, 1);
    part_comp.created_at = two_hours_ago;
    part_comp.expires_at = Some(two_hours_ago + ChronoDuration::hours(1));

    let orig_token = ChargeToken {
        uid: Uid::new("u1").unwrap(),
        lease_id: Uuid::now_v7(),
        lease_seq: 1,
        early: Money::from_micros(500_000),
        late: Money::from_micros(500_000),
        parts: 1,
    };
    let fresh_parent = Uuid::now_v7();
    let new_token = ChargeToken {
        uid: Uid::new("u1").unwrap(),
        lease_id: Uuid::now_v7(),
        lease_seq: 2,
        early: Money::from_micros(300_000),
        late: Money::from_micros(700_000),
        parts: 1,
    };

    let cp_after_dlq;
    let id_billed;
    let id_comp;
    {
        let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
        let any_log = AnyMessageLog::standalone(Arc::new(log));

        // 1. Missing DLQ entry returns None / false.
        assert_eq!(any_log.peek_dlq("nonexistent-dlq-id").await.unwrap(), None);
        assert!(
            !any_log
                .replay_dlq_with_options("nonexistent-dlq-id", ReplayDlqOptions::default())
                .await
                .unwrap()
        );

        for (parent, part) in [
            (orig_parent_billed, part_billed),
            (orig_parent_comp, part_comp),
        ] {
            any_log
                .append_ingress(IngressEnvelope {
                    parent_msg_id: parent,
                    parts: smallvec![part],
                    charge: Some(orig_token.clone()),
                    dlr_origin: Some(sample_dlr_origin("smpp_01")),
                })
                .await
                .unwrap();
        }

        let leased = any_log
            .lease(&key, 10, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(leased.len(), 2);
        for item in &leased {
            any_log
                .settle_egress(EgressDisposition {
                    record_id: item.record_id,
                    parent_msg_id: item.part.parent_msg_id,
                    part_no: item.part.part_no,
                    outcome: EgressOutcome::DeadLetter {
                        reason: CompactString::new("ESME_RINVNUM"),
                    },
                    settle_late_bill: None,
                    lease_generation: item.lease_generation,
                })
                .await
                .unwrap();
        }

        let entries = any_log.list_dlq(None, 10).await.unwrap();
        assert_eq!(entries.len(), 2);
        id_billed = entries
            .iter()
            .find(|e| e.parent_msg_id == orig_parent_billed)
            .unwrap()
            .id
            .clone();
        id_comp = entries
            .iter()
            .find(|e| e.parent_msg_id == orig_parent_comp)
            .unwrap()
            .id
            .clone();

        // 2. peek_dlq exposes cid, part_no, and original ChargeToken.
        assert_eq!(
            any_log.peek_dlq(&id_billed).await.unwrap(),
            Some(DlqReplayMeta {
                cid: cid.clone(),
                part_no: 1,
                charge: Some(orig_token.clone()),
            })
        );

        let AnyMessageLog::Standalone(ref s) = *any_log else {
            unreachable!();
        };
        cp_after_dlq = s.last_wal_seq();

        // 3. Billed replay: fresh parent_msg_id + new ChargeToken + skip_early_charge_recovery=false.
        assert!(
            any_log
                .replay_dlq_with_options(
                    &id_billed,
                    ReplayDlqOptions {
                        new_parent_msg_id: Some(fresh_parent),
                        charge: Some(Some(new_token.clone())),
                        skip_early_charge_recovery: false,
                    },
                )
                .await
                .unwrap()
        );
        assert_eq!(any_log.peek_dlq(&id_billed).await.unwrap(), None);
        assert!(
            !any_log
                .replay_dlq_with_options(&id_billed, ReplayDlqOptions::default())
                .await
                .unwrap()
        );

        // 4. Complimentary replay: keep parent_msg_id, charge=Some(None), skip_early_charge_recovery=true.
        assert!(
            any_log
                .replay_dlq_with_options(
                    &id_comp,
                    ReplayDlqOptions {
                        new_parent_msg_id: None,
                        charge: Some(None),
                        skip_early_charge_recovery: true,
                    },
                )
                .await
                .unwrap()
        );
        assert_eq!(any_log.peek_dlq(&id_comp).await.unwrap(), None);

        s.shutdown().await.unwrap();
    }

    // 5. Reopen from cp_after_dlq to simulate crash before next checkpoint:
    // ONLY the billed replay emits uncheckpointed early charges (complimentary emits none).
    let (log2, report) =
        StandaloneMessageLog::open(dir.path(), WalConfig::default(), cp_after_dlq).unwrap();
    assert_eq!(report.uncheckpointed_early_charges.len(), 1);
    assert_eq!(report.uncheckpointed_early_charges[0].1, new_token);

    let replayed = log2.lease(&key, 10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(replayed.len(), 2);

    let billed_part = replayed
        .iter()
        .find(|p| p.part.parent_msg_id == fresh_parent)
        .expect("billed replay must use new_parent_msg_id");
    assert_eq!(billed_part.charge.as_ref(), Some(&new_token));
    let now = Utc::now();
    assert!((now - billed_part.part.created_at).num_seconds().abs() < 10);
    assert!(
        billed_part.part.expires_at.unwrap() > now + ChronoDuration::minutes(55),
        "expires_at must be shifted forward on replay"
    );

    let comp_part = replayed
        .iter()
        .find(|p| p.part.parent_msg_id == orig_parent_comp)
        .expect("complimentary replay keeps original parent_msg_id");
    assert_eq!(comp_part.charge, None);

    log2.shutdown().await.unwrap();
}

#[test]
fn h16_cluster_dlq_peek_replay_options_dedup_key_and_delete_10037() {
    use crate::cluster::log::{
        extract_dlq_replay_meta, is_no_message_found_delete_error, map_dlq_delete_result,
        prepare_cluster_dlq_replay,
    };
    use crate::{ChargeToken, ClusterQueuePayload, DlqReplayMeta, ReplayDlqOptions};
    use async_nats::jetstream::Error as JsError;
    use async_nats::jetstream::stream::{DeleteMessageError, DeleteMessageErrorKind};

    let orig_parent = Uuid::now_v7();
    let fresh_parent = Uuid::now_v7();
    let two_hours_ago = Utc::now() - ChronoDuration::hours(2);
    let mut part = sample_part("smpp_01", 2, orig_parent, 3);
    part.created_at = two_hours_ago;
    part.expires_at = Some(two_hours_ago + ChronoDuration::hours(1));
    part.traceparent = Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into());

    let orig_token = ChargeToken {
        uid: Uid::new("u_cluster").unwrap(),
        lease_id: Uuid::now_v7(),
        lease_seq: 10,
        early: Money::from_micros(250_000),
        late: Money::from_micros(750_000),
        parts: 1,
    };
    let new_token = ChargeToken {
        uid: Uid::new("u_cluster").unwrap(),
        lease_id: Uuid::now_v7(),
        lease_seq: 11,
        early: Money::from_micros(400_000),
        late: Money::from_micros(600_000),
        parts: 1,
    };

    let base_payload = ClusterQueuePayload {
        part,
        charge: Some(orig_token.clone()),
        dlr_origin: Some(sample_dlr_origin("smpp_01")),
    };

    // 1. peek_dlq metadata extraction
    let meta = extract_dlq_replay_meta(&base_payload);
    assert_eq!(
        meta,
        DlqReplayMeta {
            cid: Cid::new("smpp_01").unwrap(),
            part_no: 3,
            charge: Some(orig_token.clone()),
        }
    );

    // 2. Billed replay: fresh parent_msg_id & charge override, while Nats-Msg-Id stays keyed on
    // immutable (seq, orig_parent, part_no).
    let mut billed_payload = base_payload.clone();
    let (subject, headers, encoded) = prepare_cluster_dlq_replay(
        42,
        &mut billed_payload,
        ReplayDlqOptions {
            new_parent_msg_id: Some(fresh_parent),
            charge: Some(Some(new_token.clone())),
            skip_early_charge_recovery: false,
        },
    );
    assert_eq!(subject, "smsg.mt.smpp_01.2");
    assert_eq!(
        headers
            .get("Nats-Msg-Id")
            .map(async_nats::HeaderValue::as_str),
        Some(format!("replay:42:{orig_parent}:3").as_str())
    );
    assert_eq!(
        headers
            .get("X-Smsg-Schema-Version")
            .map(async_nats::HeaderValue::as_str),
        Some("1")
    );
    assert_eq!(
        headers
            .get("traceparent")
            .map(async_nats::HeaderValue::as_str),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    let decoded_billed = ClusterQueuePayload::decode_wire(&encoded).unwrap();
    assert_eq!(decoded_billed.part.parent_msg_id, fresh_parent);
    assert_eq!(decoded_billed.charge, Some(new_token));
    assert!(
        decoded_billed.part.expires_at.unwrap() > Utc::now() + ChronoDuration::minutes(55),
        "cluster replay must refresh created_at and shift expires_at forward"
    );

    // 3. Complimentary replay: clears charge to None, keeps orig_parent, keeps immutable Nats-Msg-Id.
    let mut comp_payload = base_payload.clone();
    let (_sub, comp_headers, comp_encoded) = prepare_cluster_dlq_replay(
        42,
        &mut comp_payload,
        ReplayDlqOptions {
            new_parent_msg_id: None,
            charge: Some(None),
            skip_early_charge_recovery: true,
        },
    );
    assert_eq!(
        comp_headers
            .get("Nats-Msg-Id")
            .map(async_nats::HeaderValue::as_str),
        Some(format!("replay:42:{orig_parent}:3").as_str())
    );
    let decoded_comp = ClusterQueuePayload::decode_wire(&comp_encoded).unwrap();
    assert_eq!(decoded_comp.part.parent_msg_id, orig_parent);
    assert_eq!(decoded_comp.charge, None);

    // 4. Legacy replay: charge=None preserves stored charge.
    let mut legacy_payload = base_payload;
    let (_sub, _hdrs, legacy_encoded) = prepare_cluster_dlq_replay(
        42,
        &mut legacy_payload,
        ReplayDlqOptions::legacy_complimentary(),
    );
    let decoded_legacy = ClusterQueuePayload::decode_wire(&legacy_encoded).unwrap();
    assert_eq!(decoded_legacy.charge, Some(orig_token));

    // 5. Post-publish delete_message(seq) 10037 (NO_MESSAGE_FOUND) is treated as Ok(true);
    // other JetStream/transport errors still propagate Err.
    let err_10037: JsError =
        serde_json::from_str(r#"{"code":404,"err_code":10037,"description":"no message found"}"#)
            .unwrap();
    let delete_10037 = DeleteMessageError::new(DeleteMessageErrorKind::JetStream(err_10037));
    assert!(is_no_message_found_delete_error(&delete_10037));
    assert!(map_dlq_delete_result(42, Err(delete_10037)).unwrap());
    assert!(map_dlq_delete_result(42, Ok(true)).unwrap());

    let err_other: JsError = serde_json::from_str(
        r#"{"code":500,"err_code":10057,"description":"stream message delete failed"}"#,
    )
    .unwrap();
    let delete_other = DeleteMessageError::new(DeleteMessageErrorKind::JetStream(err_other));
    assert!(!is_no_message_found_delete_error(&delete_other));
    assert!(map_dlq_delete_result(42, Err(delete_other)).is_err());

    let delete_timeout = DeleteMessageError::new(DeleteMessageErrorKind::TimedOut);
    assert!(map_dlq_delete_result(42, Err(delete_timeout)).is_err());
}
