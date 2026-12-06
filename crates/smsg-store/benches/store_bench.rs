use bytes::Bytes;
use chrono::Utc;
use compact_str::CompactString;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use fjall::PersistMode;
use smallvec::smallvec;
use smsg_core::{Cid, DlrLevel, HttpMethod};
use smsg_store::{
    DlrConfig, DlrKey, DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore, IngressEnvelope,
    MessageLog, MtPart, StandaloneDlrStore, StandaloneMessageLog, WalConfig,
};
use std::sync::Arc;
use tempfile::tempdir;
use uuid::Uuid;

fn make_envelope(cid: &Cid) -> IngressEnvelope {
    let parent = Uuid::now_v7();
    IngressEnvelope {
        parent_msg_id: parent,
        parts: smallvec![MtPart {
            parent_msg_id: parent,
            part_no: 1,
            total_parts: 1,
            cid: cid.clone(),
            priority: 0,
            source_addr: CompactString::new("SENDER"),
            destination_addr: CompactString::new("6281234567890"),
            short_message: Bytes::from_static(b"Benchmark SMS payload for WAL group commit"),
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
        }],
        charge: None,
        dlr_origin: None,
    }
}

fn bench_wal_group_commit(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let dir = tempdir().unwrap();
    let cfg = WalConfig {
        sync_mode: PersistMode::SyncData,
        ..WalConfig::default()
    };
    let (log, _) = rt.block_on(async { StandaloneMessageLog::open(dir.path(), cfg, 0).unwrap() });
    let log = Arc::new(log);
    let cid = Cid::new("smpp_01").unwrap();

    let mut group = c.benchmark_group("wal_append_ingress_syncdata");
    for concurrency in [1usize, 64, 256] {
        group.throughput(Throughput::Elements(concurrency as u64));
        group.bench_with_input(
            BenchmarkId::from_parameter(concurrency),
            &concurrency,
            |b, &n| {
                b.to_async(&rt).iter(|| {
                    let log = log.clone();
                    let cid = cid.clone();
                    async move {
                        let mut handles = Vec::with_capacity(n);
                        for _ in 0..n {
                            let log = log.clone();
                            let env = make_envelope(&cid);
                            handles.push(tokio::spawn(async move {
                                log.append_ingress(env).await.unwrap()
                            }));
                        }
                        for h in handles {
                            let _ = h.await.unwrap();
                        }
                    }
                });
            },
        );
    }
    group.finish();

    rt.block_on(async {
        let _ = log.shutdown().await;
    });
}

fn bench_dlr_out_of_order_correlation(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let dir = tempdir().unwrap();
    let store = Arc::new(StandaloneDlrStore::open(dir.path(), DlrConfig::default()).unwrap());
    let cid = Cid::new("smpp_01").unwrap();
    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let mut group = c.benchmark_group("dlr_sharded_out_of_order");
    group.throughput(Throughput::Elements(1));
    group.bench_function("receipt_then_submit_resp", |b| {
        b.to_async(&rt).iter(|| {
            let store = store.clone();
            let cid = cid.clone();
            let id_num = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async move {
                let smsc_id = CompactString::from(format!("SM-{id_num}"));
                let key = DlrKey::new(cid.clone(), smsc_id.clone());
                let receipt = DlrReceiptRecord {
                    id_smsc: smsc_id,
                    sub: CompactString::new("001"),
                    dlvrd: CompactString::new("001"),
                    submit_date: CompactString::new("2612051200"),
                    done_date: CompactString::new("2612051201"),
                    stat: CompactString::new("DELIVRD"),
                    err: CompactString::new("000"),
                    text: CompactString::new("ok"),
                    is_final: true,
                };
                let reg = DlrRegistration {
                    parent_msg_id: Uuid::now_v7(),
                    origin: DlrOrigin::Http {
                        url: "https://example.test/dlr".into(),
                        method: HttpMethod::Post,
                        level: DlrLevel::All,
                        connector: cid,
                        traceparent: None,
                    },
                    expiry_secs: 3600,
                    cdr_meta: None,
                };
                let _ = store.on_receipt(key.clone(), receipt).await.unwrap();
                let _ = store.on_submit_resp(key, reg).await.unwrap();
            }
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_wal_group_commit,
    bench_dlr_out_of_order_correlation
);
criterion_main!(benches);
