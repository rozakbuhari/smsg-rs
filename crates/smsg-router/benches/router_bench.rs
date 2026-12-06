use bytes::Bytes;
use chrono::{TimeZone, Utc};
use compact_str::CompactString;
use criterion::{Criterion, black_box, criterion_group, criterion_main};
use smallvec::SmallVec;
use smsg_core::{Cid, Gid, Money, PduParamLocks, RoutableMt, Uid};
use smsg_router::{
    CompiledTable, FilterContext, FilterDef, MtRoute, MtRouteKind, WeightedTarget,
    select_mt_connector,
};

fn build_10k_telecom_routes() -> Vec<MtRoute> {
    let mut routes = Vec::with_capacity(10_000);
    let connectors: Vec<Cid> = (0..16)
        .map(|i| Cid::new_unchecked(format!("smpp_{i:02}")))
        .collect();

    // 1. Default route (order 0)
    routes.push(MtRoute {
        order: 0,
        filters: vec![],
        kind: MtRouteKind::Default(connectors[0].clone()),
        rate: Money::from_micros(50_000),
    });

    // 2. 8,500 E.164 prefix routes (PrefixList + DestinationAddr literal-prefix regexes)
    for i in 0..8_500u32 {
        let order = 10_000 - i;
        let cc = match i % 5 {
            0 => "62", // Indonesia
            1 => "65", // Singapore
            2 => "60", // Malaysia
            3 => "44", // UK
            _ => "1",  // US/CA
        };
        let prefix = format!("{cc}{:06}", 800_000 + i);
        let mut filters = if i % 2 == 0 {
            vec![FilterDef::PrefixList(vec![CompactString::new(&prefix)])]
        } else {
            vec![FilterDef::DestinationAddr(format!(r"^{prefix}\d+$"))]
        };
        // Mix in user & tag filters on a subset of prefix routes
        if i % 7 == 0 {
            filters.push(FilterDef::User(Uid::new_unchecked(format!(
                "u{:03}",
                i % 200
            ))));
        }
        if i % 11 == 0 {
            filters.push(FilterDef::Tag(CompactString::new(if i % 2 == 0 {
                "otp"
            } else {
                "trans"
            })));
        }
        routes.push(MtRoute {
            order,
            filters,
            kind: MtRouteKind::Static(connectors[(i as usize) % connectors.len()].clone()),
            rate: Money::from_micros(10_000 + i64::from(i)),
        });
    }

    // 3. 700 User-specific routes
    for i in 0..700u32 {
        let order = 1_500 - i;
        let uid = Uid::new_unchecked(format!("vip_{i:03}"));
        let mut filters = vec![FilterDef::User(uid)];
        if i % 3 == 0 {
            filters.push(FilterDef::Tag(CompactString::new("priority")));
        }
        routes.push(MtRoute {
            order,
            filters,
            kind: MtRouteKind::Failover(vec![
                connectors[(i as usize) % connectors.len()].clone(),
                connectors[((i as usize) + 1) % connectors.len()].clone(),
            ]),
            rate: Money::from_micros(25_000),
        });
    }

    // 4. 500 Tag-specific routes
    for i in 0..500u32 {
        let order = 800 - i;
        routes.push(MtRoute {
            order,
            filters: vec![FilterDef::Tag(CompactString::new(format!("camp_{i:03}")))],
            kind: MtRouteKind::RandomRoundrobin(vec![
                connectors[(i as usize) % connectors.len()].clone(),
                connectors[((i as usize) + 2) % connectors.len()].clone(),
            ]),
            rate: Money::from_micros(30_000),
        });
    }

    // 5. 299 SourceAddr prefix & non-prefix regex routes
    for i in 0..299u32 {
        let order = 300 - i;
        let filter = if i < 200 {
            FilterDef::SourceAddr(format!("^BRAND{i:03}.*"))
        } else if i < 250 {
            FilterDef::DestinationAddr(format!("^(?:99|98){:04}", i))
        } else {
            FilterDef::ShortMessage(format!("^PROMO_{i:03}"))
        };
        routes.push(MtRoute {
            order,
            filters: vec![filter],
            kind: MtRouteKind::Static(connectors[(i as usize) % connectors.len()].clone()),
            rate: Money::from_micros(40_000),
        });
    }

    assert_eq!(routes.len(), 10_000);
    routes
}

fn make_mt(uid: &str, src: &str, dst: &str, msg: &'static [u8], tags: &[&str]) -> RoutableMt {
    RoutableMt {
        uid: Uid::new_unchecked(uid),
        gid: Gid::new_unchecked("g1"),
        username: CompactString::new(uid),
        source_addr: CompactString::new(src),
        destination_addr: CompactString::new(dst),
        short_message: Bytes::from_static(msg),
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
        tags: tags.iter().map(|t| CompactString::new(t)).collect(),
        custom_tlvs: SmallVec::new(),
        locks: PduParamLocks::empty(),
        datetime: Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap(),
    }
}

fn bench_router_10k(c: &mut Criterion) {
    let routes = build_10k_telecom_routes();
    let table = CompiledTable::compile(routes).expect("compile 10k routes");

    let mt_prefix_hit = make_mt(
        "u010",
        "ACME",
        "6280001098765",
        b"Your code is 123456",
        &["otp"],
    );
    let mt_user_hit = make_mt("vip_042", "BANK", "999000111222", b"Alert", &["priority"]);
    let mt_default_fallback = make_mt("regular", "UNKNOWN", "33123456789", b"Hello world", &[]);

    let ctx_prefix = FilterContext::from_mt(&mt_prefix_hit);
    let ctx_user = FilterContext::from_mt(&mt_user_hit);
    let ctx_default = FilterContext::from_mt(&mt_default_fallback);

    assert!(table.resolve(&ctx_prefix).is_some());
    assert!(table.resolve(&ctx_user).is_some());
    assert_eq!(table.resolve(&ctx_default).unwrap().order, 0);

    let mut group = c.benchmark_group("router_10k");
    group.bench_function("resolve_e164_prefix_hit", |b| {
        b.iter(|| black_box(table.resolve(black_box(&ctx_prefix))))
    });
    group.bench_function("resolve_user_tag_hit", |b| {
        b.iter(|| black_box(table.resolve(black_box(&ctx_user))))
    });
    group.bench_function("resolve_default_fallback", |b| {
        b.iter(|| black_box(table.resolve(black_box(&ctx_default))))
    });

    let weighted_route = MtRoute {
        order: 500,
        filters: vec![],
        kind: MtRouteKind::Weighted(vec![
            WeightedTarget::new(Cid::new_unchecked("smpp_00"), 50),
            WeightedTarget::new(Cid::new_unchecked("smpp_01"), 25),
            WeightedTarget::new(Cid::new_unchecked("smpp_02"), 15),
            WeightedTarget::new(Cid::new_unchecked("smpp_03"), 10),
        ]),
        rate: Money::from_micros(10_000),
    };
    group.bench_function("select_weighted_4_connectors", |b| {
        b.iter(|| black_box(select_mt_connector(black_box(&weighted_route), |_| true)))
    });
    group.finish();
}

criterion_group!(benches, bench_router_10k);
criterion_main!(benches);
