pub mod billing;
pub mod compile;
pub mod filters;
pub mod routes;
pub mod snapshot;

pub use billing::{SubmitSmBill, calculate_bill};
pub use compile::{
    CompiledTable, DigitNode, DigitTrie, NO_BITMAP, NO_CHILD, select_mo_connector,
    select_mt_connector,
};
pub use filters::{FilterContext, FilterDef, RouterError, eval_filter, eval_filters};
pub use routes::{
    InterceptorRule, MoRoute, MoRouteKind, MtRoute, MtRouteKind, RouteEntry, WeightedTarget,
    weight_share_percent,
};
pub use snapshot::{GatewaySnapshot, SnapshotStore};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use chrono::{DateTime, NaiveDate, NaiveTime, TimeZone, Utc};
    use compact_str::CompactString;
    use proptest::prelude::*;
    use smallvec::SmallVec;
    use smsg_core::{
        Cid, CustomTlv, Gid, MoConnectorRef, Money, MtQuotas, PduParamLocks, RoutableMo,
        RoutableMt, TlvValueType, Uid,
    };
    use std::collections::HashSet;
    use std::sync::Arc;

    fn sample_mt() -> RoutableMt {
        RoutableMt {
            uid: Uid::new("u1").unwrap(),
            gid: Gid::new("g1").unwrap(),
            username: CompactString::new("alice"),
            source_addr: CompactString::new("ACME-OTP"),
            destination_addr: CompactString::new("628111234567"),
            short_message: Bytes::from_static(b"Your OTP is 123456"),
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
            tags: smallvec::smallvec![CompactString::new("otp"), CompactString::new("vip")],
            custom_tlvs: smallvec::smallvec![CustomTlv {
                tag: 0x1400,
                value_type: TlvValueType::OctetString,
                value: Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]),
            }],
            locks: PduParamLocks::empty(),
            datetime: Utc.with_ymd_and_hms(2026, 12, 5, 14, 30, 0).unwrap(),
        }
    }

    fn sample_mo() -> RoutableMo {
        RoutableMo {
            cid: Cid::new("smpp_01").unwrap(),
            source_addr: CompactString::new("628123456789"),
            destination_addr: CompactString::new("9988"),
            short_message: Bytes::from_static(b"STOP"),
            data_coding: 0,
            esm_class: 0,
            priority_flag: 0,
            validity_period: None,
            source_addr_ton: 1,
            source_addr_npi: 1,
            dest_addr_ton: 2,
            dest_addr_npi: 1,
            tags: smallvec::smallvec![CompactString::new("inbound")],
            custom_tlvs: SmallVec::new(),
            datetime: Utc.with_ymd_and_hms(2026, 12, 5, 14, 30, 0).unwrap(),
        }
    }

    fn resolve_naive<'a, R: RouteEntry>(routes: &'a [R], ctx: &FilterContext<'_>) -> Option<&'a R> {
        let mut indexed: Vec<(usize, &R)> = routes.iter().enumerate().collect();
        indexed.sort_by(|(ia, a), (ib, b)| b.order().cmp(&a.order()).then_with(|| ia.cmp(ib)));
        indexed
            .into_iter()
            .find(|(_, r)| eval_filters(r.filters(), ctx))
            .map(|(_, r)| r)
    }

    #[test]
    fn all_16_filters_semantics() {
        let mt = sample_mt();
        let ctx = FilterContext::from_mt(&mt);

        // 10 Jasmin filters
        assert!(eval_filter(&FilterDef::Transparent, &ctx));
        assert!(!eval_filter(
            &FilterDef::Connector(Cid::new("smpp_01").unwrap()),
            &ctx
        ));
        assert!(eval_filter(&FilterDef::User(Uid::new("u1").unwrap()), &ctx));
        assert!(eval_filter(
            &FilterDef::Group(Gid::new("g1").unwrap()),
            &ctx
        ));
        // Prefix-anchored regexes: "ACME" matches "ACME-OTP", "OTP" does NOT match at start.
        assert!(eval_filter(&FilterDef::SourceAddr("ACME".into()), &ctx));
        assert!(!eval_filter(&FilterDef::SourceAddr("OTP".into()), &ctx));
        assert!(eval_filter(
            &FilterDef::DestinationAddr("62811".into()),
            &ctx
        ));
        assert!(!eval_filter(
            &FilterDef::DestinationAddr("8111".into()),
            &ctx
        ));
        assert!(eval_filter(
            &FilterDef::ShortMessage("Your OTP".into()),
            &ctx
        ));
        assert!(!eval_filter(
            &FilterDef::ShortMessage("123456".into()),
            &ctx
        ));
        assert!(eval_filter(
            &FilterDef::DateInterval {
                start: NaiveDate::from_ymd_opt(2026, 12, 5).unwrap(),
                end: NaiveDate::from_ymd_opt(2026, 12, 5).unwrap(),
            },
            &ctx
        ));
        assert!(!eval_filter(
            &FilterDef::DateInterval {
                start: NaiveDate::from_ymd_opt(2026, 12, 6).unwrap(),
                end: NaiveDate::from_ymd_opt(2026, 12, 10).unwrap(),
            },
            &ctx
        ));
        assert!(eval_filter(
            &FilterDef::TimeInterval {
                start: NaiveTime::from_hms_opt(14, 30, 0).unwrap(),
                end: NaiveTime::from_hms_opt(14, 30, 0).unwrap(),
            },
            &ctx
        ));
        assert!(!eval_filter(
            &FilterDef::TimeInterval {
                start: NaiveTime::from_hms_opt(14, 30, 1).unwrap(),
                end: NaiveTime::from_hms_opt(23, 59, 59).unwrap(),
            },
            &ctx
        ));
        assert!(eval_filter(&FilterDef::Tag("otp".into()), &ctx));
        assert!(!eval_filter(&FilterDef::Tag("promo".into()), &ctx));

        // 6 Modern native filters
        assert!(eval_filter(
            &FilterDef::Not(Box::new(FilterDef::Tag("promo".into()))),
            &ctx
        ));
        assert!(eval_filter(
            &FilterDef::Any(vec![
                FilterDef::Tag("promo".into()),
                FilterDef::Tag("vip".into())
            ]),
            &ctx
        ));
        assert!(!eval_filter(&FilterDef::Any(vec![]), &ctx));
        assert!(eval_filter(
            &FilterDef::PrefixList(vec!["62812".into(), "62811".into()]),
            &ctx
        ));
        assert!(eval_filter(
            &FilterDef::Length {
                min: Some(18),
                max: Some(18),
            },
            &ctx
        ));
        assert!(!eval_filter(
            &FilterDef::Length {
                min: Some(19),
                max: None,
            },
            &ctx
        ));
        assert!(eval_filter(&FilterDef::DataCoding(vec![0, 8]), &ctx));
        assert!(!eval_filter(&FilterDef::DataCoding(vec![8]), &ctx));
        assert!(eval_filter(
            &FilterDef::Tlv {
                tag: 0x1400,
                value_hex: None,
            },
            &ctx
        ));
        assert!(eval_filter(
            &FilterDef::Tlv {
                tag: 0x1400,
                value_hex: Some("deadBEEF".into()),
            },
            &ctx
        ));
        assert!(!eval_filter(
            &FilterDef::Tlv {
                tag: 0x1400,
                value_hex: Some("CAFE".into()),
            },
            &ctx
        ));

        // MO connector filter
        let mo = sample_mo();
        let mo_ctx = FilterContext::from_mo(&mo);
        assert!(eval_filter(
            &FilterDef::Connector(Cid::new("smpp_01").unwrap()),
            &mo_ctx
        ));
    }

    #[test]
    fn quota_threshold_filter_matching_compilation_and_spillover() {
        let mt = sample_mt();
        let c_primary = Cid::new("smpp_01").unwrap();
        let c_spillover = Cid::new("smpp_02").unwrap();

        // Empty QuotaThreshold rejected at compile time.
        let invalid_route = MtRoute {
            order: 100,
            filters: vec![FilterDef::QuotaThreshold {
                submit_sm_count_lte: None,
                balance_micros_lte: None,
            }],
            kind: MtRouteKind::Static(c_spillover.clone()),
            rate: Money::ZERO,
        };
        assert!(matches!(
            CompiledTable::compile(vec![invalid_route]),
            Err(RouterError::EmptyQuotaThreshold)
        ));

        // Spillover route (order 100) triggers when submit_sm_count <= 5; default (order 0) otherwise.
        let routes = vec![
            MtRoute {
                order: 100,
                filters: vec![
                    FilterDef::User(Uid::new("u1").unwrap()),
                    FilterDef::QuotaThreshold {
                        submit_sm_count_lte: Some(5),
                        balance_micros_lte: None,
                    },
                ],
                kind: MtRouteKind::Static(c_spillover.clone()),
                rate: Money::from_micros(20_000),
            },
            MtRoute {
                order: 50,
                filters: vec![FilterDef::QuotaThreshold {
                    submit_sm_count_lte: None,
                    balance_micros_lte: Some(1_000_000),
                }],
                kind: MtRouteKind::Static(c_spillover.clone()),
                rate: Money::from_micros(15_000),
            },
            MtRoute {
                order: 0,
                filters: vec![],
                kind: MtRouteKind::Default(c_primary.clone()),
                rate: Money::from_micros(10_000),
            },
        ];
        let table = CompiledTable::compile(routes).unwrap();

        // Unlimited quotas (None) never match QuotaThreshold -> routes to default primary.
        let ctx_unlimited = FilterContext::from_mt(&mt);
        assert_eq!(table.resolve(&ctx_unlimited).unwrap().order, 0);

        // High quotas above thresholds -> routes to default primary.
        let q_high = MtQuotas {
            balance: Some(Money::from_micros(5_000_000)),
            submit_sm_count: Some(50),
            ..Default::default()
        };
        let ctx_high = FilterContext::from_mt(&mt).with_quotas(&q_high);
        assert_eq!(table.resolve(&ctx_high).unwrap().order, 0);

        // submit_sm_count == 5 (inclusive <=) -> hits spillover route order 100.
        let q_sms_low = MtQuotas {
            balance: Some(Money::from_micros(5_000_000)),
            submit_sm_count: Some(5),
            ..Default::default()
        };
        let ctx_sms_low = FilterContext::from_mt(&mt).with_quotas(&q_sms_low);
        assert_eq!(table.resolve(&ctx_sms_low).unwrap().order, 100);

        // balance <= 1_000_000 while sms_count is high -> hits balance threshold route order 50.
        let q_bal_low = MtQuotas {
            balance: Some(Money::from_micros(1_000_000)),
            submit_sm_count: Some(50),
            ..Default::default()
        };
        let ctx_bal_low = FilterContext::from_mt(&mt).with_quotas(&q_bal_low);
        assert_eq!(table.resolve(&ctx_bal_low).unwrap().order, 50);

        // Combined threshold requires BOTH bounds to hold.
        let both_filter = FilterDef::QuotaThreshold {
            submit_sm_count_lte: Some(10),
            balance_micros_lte: Some(2_000_000),
        };
        assert!(!eval_filter(&both_filter, &ctx_sms_low));
        assert!(!eval_filter(&both_filter, &ctx_bal_low));
        let q_both_low = MtQuotas {
            balance: Some(Money::from_micros(1_500_000)),
            submit_sm_count: Some(3),
            ..Default::default()
        };
        let ctx_both_low = FilterContext::from_mt(&mt).with_quotas(&q_both_low);
        assert!(eval_filter(&both_filter, &ctx_both_low));

        // JSON deserialization with omitted optional fields works via #[serde(default)].
        let parsed: FilterDef =
            serde_json::from_str(r#"{"QuotaThreshold":{"submit_sm_count_lte":10}}"#).unwrap();
        assert_eq!(
            parsed,
            FilterDef::QuotaThreshold {
                submit_sm_count_lte: Some(10),
                balance_micros_lte: None,
            }
        );
    }

    #[test]
    fn binary_ucs2_short_message_never_panics() {
        let mut mt = sample_mt();
        // Invalid UTF-8 bytes (e.g. raw UCS-2 / binary UDH)
        mt.short_message = Bytes::from_static(&[0xFF, 0xFE, 0x00, 0x41, 0x80, 0x99]);
        mt.data_coding = 8;

        let route = MtRoute {
            order: 10,
            filters: vec![FilterDef::ShortMessage(".*A.*".into())],
            kind: MtRouteKind::Static(Cid::new("smpp_01").unwrap()),
            rate: Money::ZERO,
        };
        let table = CompiledTable::compile(vec![route]).unwrap();
        let ctx = FilterContext::from_mt(&mt);
        assert!(table.resolve(&ctx).is_some());
        assert!(eval_filter(&FilterDef::ShortMessage(".*A.*".into()), &ctx));
    }

    #[test]
    fn route_validation_enforces_order_and_mo_failover_rules() {
        let c1 = Cid::new("smpp_01").unwrap();
        let c2 = Cid::new("smpp_02").unwrap();

        // Default with order > 0 rejected
        let bad_default = MtRoute {
            order: 10,
            filters: vec![],
            kind: MtRouteKind::Default(c1.clone()),
            rate: Money::ZERO,
        };
        assert!(matches!(
            bad_default.validate(),
            Err(RouterError::InvalidOrder { order: 10, .. })
        ));

        // Non-default with order == 0 rejected
        let bad_static = MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Static(c1.clone()),
            rate: Money::ZERO,
        };
        assert!(matches!(
            bad_static.validate(),
            Err(RouterError::InvalidOrder { order: 0, .. })
        ));

        // Empty connector list rejected
        let bad_rr = MtRoute {
            order: 5,
            filters: vec![],
            kind: MtRouteKind::RandomRoundrobin(vec![]),
            rate: Money::ZERO,
        };
        assert!(matches!(
            bad_rr.validate(),
            Err(RouterError::EmptyConnectorList)
        ));

        // MO Failover rejects mixed Http + Smpps
        let mixed_mo = MoRoute {
            order: 10,
            filters: vec![],
            kind: MoRouteKind::Failover(vec![
                MoConnectorRef::Http(c1.clone()),
                MoConnectorRef::Smpps("esme1".into()),
            ]),
        };
        assert!(matches!(
            mixed_mo.validate(),
            Err(RouterError::MixedFailoverConnectors)
        ));

        // MO Failover accepts homogeneous Http connectors
        let ok_mo = MoRoute {
            order: 10,
            filters: vec![],
            kind: MoRouteKind::Failover(vec![MoConnectorRef::Http(c1), MoConnectorRef::Http(c2)]),
        };
        assert!(ok_mo.validate().is_ok());
    }

    #[test]
    fn digit_trie_node_size_and_lookup() {
        assert_eq!(std::mem::size_of::<DigitNode>(), 48);

        let mut trie = DigitTrie::new();
        assert!(trie.insert("62", 1));
        assert!(trie.insert("628", 2));
        assert!(trie.insert("62811", 3));
        assert!(!trie.insert("+628", 4));
        assert!(!trie.insert("", 5));

        let m1 = trie.lookup("62811999");
        assert_eq!(m1.iter().collect::<Vec<_>>(), vec![1, 2, 3]);

        let m2 = trie.lookup("62822");
        assert_eq!(m2.iter().collect::<Vec<_>>(), vec![1, 2]);

        let m3 = trie.lookup("+62811");
        assert_eq!(m3.iter().collect::<Vec<_>>(), vec![1, 2, 3]);

        // Double '+' or non-digit after '+' does not match
        assert!(trie.lookup("++62811").is_empty());
        assert!(trie.lookup("+abc").is_empty());
    }

    #[test]
    fn plus_prefixed_destination_matches_digit_trie_and_prefix_list() {
        let c1 = Cid::new("smpp_01").unwrap();
        let c2 = Cid::new("smpp_02").unwrap();

        // Route 100: primary-indexed DigitTrie via PrefixList(["628"])
        // Route 50: residual PrefixList(["65", "+44"]) with User primary index
        let routes = vec![
            MtRoute {
                order: 100,
                filters: vec![FilterDef::PrefixList(vec!["628".into()])],
                kind: MtRouteKind::Static(c1.clone()),
                rate: Money::ZERO,
            },
            MtRoute {
                order: 50,
                filters: vec![
                    FilterDef::User(Uid::new("u1").unwrap()),
                    FilterDef::PrefixList(vec!["65".into(), "+44".into()]),
                ],
                kind: MtRouteKind::Static(c2.clone()),
                rate: Money::ZERO,
            },
        ];
        let table = CompiledTable::compile(routes.clone()).unwrap();

        let mut mt = sample_mt();
        mt.destination_addr = CompactString::new("+628111234567");
        let ctx = FilterContext::from_mt(&mt);
        assert_eq!(table.resolve(&ctx).unwrap().order, 100);
        assert_eq!(resolve_naive(&routes, &ctx).unwrap().order, 100);

        mt.destination_addr = CompactString::new("+6591234567");
        let ctx2 = FilterContext::from_mt(&mt);
        assert_eq!(table.resolve(&ctx2).unwrap().order, 50);
        assert_eq!(resolve_naive(&routes, &ctx2).unwrap().order, 50);

        mt.destination_addr = CompactString::new("+447700900123");
        let ctx3 = FilterContext::from_mt(&mt);
        assert_eq!(table.resolve(&ctx3).unwrap().order, 50);
        assert_eq!(resolve_naive(&routes, &ctx3).unwrap().order, 50);

        // Non-plus destination does not match explicit "+44" prefix
        mt.destination_addr = CompactString::new("447700900123");
        let ctx4 = FilterContext::from_mt(&mt);
        assert!(table.resolve(&ctx4).is_none());
        assert!(resolve_naive(&routes, &ctx4).is_none());
    }

    #[test]
    fn short_message_filter_decodes_ucs2_and_gsm7() {
        let c_ar = Cid::new("smpp_01").unwrap();
        let c_fa = Cid::new("smpp_02").unwrap();
        let c_gsm = Cid::new("smpp_03").unwrap();

        let routes = vec![
            // Primary-indexed ShortMessage regex for UTF-16BE Arabic
            MtRoute {
                order: 100,
                filters: vec![FilterDef::ShortMessage("مرحبا.*OTP".into())],
                kind: MtRouteKind::Static(c_ar),
                rate: Money::ZERO,
            },
            // Residual ShortMessage regex (User primary index) for UTF-16BE Persian
            MtRoute {
                order: 90,
                filters: vec![
                    FilterDef::User(Uid::new("u1").unwrap()),
                    FilterDef::ShortMessage("سلام.*456".into()),
                ],
                kind: MtRouteKind::Static(c_fa),
                rate: Money::ZERO,
            },
            // GSM-7 special characters: '@' (0x00), '$' (0x02), '_' (0x11), '€' (0x1B 0x65)
            MtRoute {
                order: 80,
                filters: vec![FilterDef::ShortMessage(r"@user \$10_€5".into())],
                kind: MtRouteKind::Static(c_gsm),
                rate: Money::ZERO,
            },
        ];
        let table = CompiledTable::compile(routes.clone()).unwrap();

        // 1. Arabic UTF-16BE (data_coding = 8)
        let mut mt_ar = sample_mt();
        mt_ar.data_coding = 8;
        mt_ar.short_message = smsg_sms::coding::encode_text("مرحبا OTP 123", 8).unwrap();
        let ctx_ar = FilterContext::from_mt(&mt_ar);
        assert_eq!(table.resolve(&ctx_ar).unwrap().order, 100);
        assert_eq!(resolve_naive(&routes, &ctx_ar).unwrap().order, 100);

        // 2. Persian Flash UCS-2 (data_coding = 0x18)
        let mut mt_fa = sample_mt();
        mt_fa.data_coding = 0x18;
        mt_fa.short_message = smsg_sms::coding::encode_text("سلام کد 456", 0x18).unwrap();
        let ctx_fa = FilterContext::from_mt(&mt_fa);
        assert_eq!(table.resolve(&ctx_fa).unwrap().order, 90);
        assert_eq!(resolve_naive(&routes, &ctx_fa).unwrap().order, 90);

        // 3. GSM-7 special characters (data_coding = 0)
        let mut mt_gsm = sample_mt();
        mt_gsm.data_coding = 0;
        mt_gsm.short_message = smsg_sms::coding::encode_text("@user $10_€5", 0).unwrap();
        assert_eq!(mt_gsm.short_message[0], 0x00); // '@' in GSM-7
        let ctx_gsm = FilterContext::from_mt(&mt_gsm);
        assert_eq!(table.resolve(&ctx_gsm).unwrap().order, 80);
        assert_eq!(resolve_naive(&routes, &ctx_gsm).unwrap().order, 80);
    }

    #[test]
    fn time_interval_supports_midnight_wrap() {
        let night_filter = FilterDef::TimeInterval {
            start: NaiveTime::from_hms_opt(22, 0, 0).unwrap(),
            end: NaiveTime::from_hms_opt(6, 0, 0).unwrap(),
        };
        let route = MtRoute {
            order: 50,
            filters: vec![night_filter.clone()],
            kind: MtRouteKind::Static(Cid::new("smpp_01").unwrap()),
            rate: Money::ZERO,
        };
        let table = CompiledTable::compile(vec![route]).unwrap();

        let cases = [
            ((21, 59, 59), false),
            ((22, 0, 0), true),
            ((23, 30, 0), true),
            ((0, 0, 0), true),
            ((3, 15, 0), true),
            ((6, 0, 0), true),
            ((6, 0, 1), false),
            ((12, 0, 0), false),
        ];

        for ((h, m, s), expected) in cases {
            let mut mt = sample_mt();
            mt.datetime = Utc.with_ymd_and_hms(2026, 12, 5, h, m, s).unwrap();
            let ctx = FilterContext::from_mt(&mt);
            assert_eq!(
                eval_filter(&night_filter, &ctx),
                expected,
                "eval_filter mismatch at {h:02}:{m:02}:{s:02}"
            );
            assert_eq!(
                table.resolve(&ctx).is_some(),
                expected,
                "CompiledTable mismatch at {h:02}:{m:02}:{s:02}"
            );
        }
    }

    #[test]
    fn literal_prefix_extraction_is_conservative() {
        use crate::compile::extract_literal_prefix;

        assert_eq!(extract_literal_prefix("^628.*").as_deref(), Some("628"));
        assert_eq!(extract_literal_prefix(r"^628\d+$").as_deref(), Some("628"));
        assert_eq!(extract_literal_prefix("62812").as_deref(), Some("62812"));
        assert_eq!(extract_literal_prefix("^628?").as_deref(), Some("62"));
        assert_eq!(extract_literal_prefix("^628*").as_deref(), Some("62"));
        assert_eq!(extract_literal_prefix("^628+").as_deref(), Some("628"));
        assert_eq!(extract_literal_prefix("^628{0,2}").as_deref(), Some("62"));
        assert_eq!(extract_literal_prefix("^628|659"), None);
        assert_eq!(
            extract_literal_prefix("^628(11|12)$").as_deref(),
            Some("628")
        );
        assert_eq!(extract_literal_prefix("^(628|659)"), None);
        assert_eq!(extract_literal_prefix("(?i)abc"), None);
        assert_eq!(extract_literal_prefix(".*"), None);
    }

    #[test]
    fn src_index_ancestor_propagation_matches_all_prefixes() {
        let c1 = Cid::new("smpp_01").unwrap();
        let c2 = Cid::new("smpp_02").unwrap();
        let c3 = Cid::new("smpp_03").unwrap();

        // Higher order on shorter prefix "AB", lower order on longer prefix "ABCD"
        let routes = vec![
            MtRoute {
                order: 100,
                filters: vec![FilterDef::SourceAddr("^AB.*".into())],
                kind: MtRouteKind::Static(c1.clone()),
                rate: Money::ZERO,
            },
            MtRoute {
                order: 50,
                filters: vec![FilterDef::SourceAddr("^ABCD.*".into())],
                kind: MtRouteKind::Static(c2.clone()),
                rate: Money::ZERO,
            },
            MtRoute {
                order: 20,
                filters: vec![FilterDef::SourceAddr("^AC.*".into())],
                kind: MtRouteKind::Static(c3),
                rate: Money::ZERO,
            },
        ];

        let table = CompiledTable::compile(routes).unwrap();
        let mut mt = sample_mt();

        mt.source_addr = CompactString::new("ABCDEF");
        let matched = table.resolve(&FilterContext::from_mt(&mt)).unwrap();
        assert_eq!(matched.order, 100);

        mt.source_addr = CompactString::new("AD");
        assert!(table.resolve(&FilterContext::from_mt(&mt)).is_none());
    }

    #[test]
    fn connector_selection_modes() {
        let c1 = Cid::new("smpp_01").unwrap();
        let c2 = Cid::new("smpp_02").unwrap();
        let c3 = Cid::new("smpp_03").unwrap();

        let failover = MtRoute {
            order: 10,
            filters: vec![],
            kind: MtRouteKind::Failover(vec![c1.clone(), c2.clone(), c3.clone()]),
            rate: Money::ZERO,
        };
        // First bound is c2
        let picked = select_mt_connector(&failover, |c| *c == c2 || *c == c3);
        assert_eq!(picked, Some(c2.clone()));
        assert_eq!(select_mt_connector(&failover, |_| false), None);

        let rr = MtRoute {
            order: 10,
            filters: vec![],
            kind: MtRouteKind::RandomRoundrobin(vec![c1.clone(), c2.clone()]),
            rate: Money::ZERO,
        };
        let mut seen = HashSet::new();
        for _ in 0..50 {
            if let Some(c) = select_mt_connector(&rr, |_| true) {
                seen.insert(c);
            }
        }
        assert!(seen.contains(&c1) && seen.contains(&c2));
        assert_eq!(select_mt_connector(&rr, |c| *c == c1), Some(c1));
    }

    #[test]
    fn weighted_route_validation_and_serde() {
        let c1 = Cid::new("smpp_01").unwrap();
        let c2 = Cid::new("smpp_02").unwrap();

        // Empty list rejected
        let empty = MtRoute {
            order: 10,
            filters: vec![],
            kind: MtRouteKind::Weighted(vec![]),
            rate: Money::ZERO,
        };
        assert!(matches!(
            empty.validate(),
            Err(RouterError::EmptyConnectorList)
        ));

        // All-zero weights rejected
        let all_zero = MtRoute {
            order: 10,
            filters: vec![],
            kind: MtRouteKind::Weighted(vec![
                WeightedTarget::new(c1.clone(), 0),
                WeightedTarget::new(c2.clone(), 0),
            ]),
            rate: Money::ZERO,
        };
        assert!(matches!(
            all_zero.validate(),
            Err(RouterError::InvalidWeights { .. })
        ));

        // Duplicate connector rejected
        let dup = MtRoute {
            order: 10,
            filters: vec![],
            kind: MtRouteKind::Weighted(vec![
                WeightedTarget::new(c1.clone(), 50),
                WeightedTarget::new(c1.clone(), 50),
            ]),
            rate: Money::ZERO,
        };
        assert!(matches!(
            dup.validate(),
            Err(RouterError::DuplicateConnector { .. })
        ));

        // Order 0 rejected for Weighted
        let bad_order = MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Weighted(vec![WeightedTarget::new(c1.clone(), 100)]),
            rate: Money::ZERO,
        };
        assert!(matches!(
            bad_order.validate(),
            Err(RouterError::InvalidOrder { order: 0, .. })
        ));

        // Drained target (weight == 0) allowed when total weight > 0
        let valid_mt = MtRoute {
            order: 10,
            filters: vec![],
            kind: MtRouteKind::Weighted(vec![
                WeightedTarget::new(c1.clone(), 70),
                WeightedTarget::new(c2.clone(), 0),
            ]),
            rate: Money::from_micros(10_000),
        };
        assert!(valid_mt.validate().is_ok());

        // MO Weighted accepts mixed Http + Smpps and rejects duplicates
        let valid_mo = MoRoute {
            order: 15,
            filters: vec![],
            kind: MoRouteKind::Weighted(vec![
                WeightedTarget::new(MoConnectorRef::Http(c1.clone()), 90),
                WeightedTarget::new(MoConnectorRef::Smpps("esme1".into()), 10),
            ]),
        };
        assert!(valid_mo.validate().is_ok());

        let dup_mo = MoRoute {
            order: 15,
            filters: vec![],
            kind: MoRouteKind::Weighted(vec![
                WeightedTarget::new(MoConnectorRef::Http(c1.clone()), 50),
                WeightedTarget::new(MoConnectorRef::Http(c1), 50),
            ]),
        };
        assert!(matches!(
            dup_mo.validate(),
            Err(RouterError::DuplicateConnector { .. })
        ));

        // Serde round-trip and `cid` alias deserialization
        let json = serde_json::to_string(&valid_mt).unwrap();
        let decoded: MtRoute = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, valid_mt);

        let alias_json = r#"{
            "order": 20,
            "filters": [],
            "kind": { "Weighted": [{ "cid": "smpp_01", "weight": 3 }, { "cid": "smpp_02", "weight": 1 }] },
            "rate": 5000
        }"#;
        let alias_decoded: MtRoute = serde_json::from_str(alias_json).unwrap();
        assert!(alias_decoded.validate().is_ok());
        assert_eq!(weight_share_percent(3, 4), 75.0);
        assert_eq!(weight_share_percent(1, 0), 0.0);
    }

    #[test]
    fn weighted_connector_selection_distribution_and_health_renormalization() {
        let c1 = Cid::new("smpp_01").unwrap();
        let c2 = Cid::new("smpp_02").unwrap();
        let c3 = Cid::new("smpp_03").unwrap();
        let c4 = Cid::new("smpp_04").unwrap();

        // 70 / 20 / 10 / 0 (c4 drained)
        let route = MtRoute {
            order: 20,
            filters: vec![],
            kind: MtRouteKind::Weighted(vec![
                WeightedTarget::new(c1.clone(), 70),
                WeightedTarget::new(c2.clone(), 20),
                WeightedTarget::new(c3.clone(), 10),
                WeightedTarget::new(c4.clone(), 0),
            ]),
            rate: Money::ZERO,
        };

        // 1. All bound: distribution matches 70/20/10 and c4 (weight 0) is never picked.
        let mut counts = std::collections::HashMap::<Cid, usize>::new();
        let draws = 10_000usize;
        for _ in 0..draws {
            let picked = select_mt_connector(&route, |_| true).unwrap();
            *counts.entry(picked).or_default() += 1;
        }
        assert_eq!(counts.get(&c4).copied().unwrap_or(0), 0);
        let p1 = counts.get(&c1).copied().unwrap_or(0) as f64 / draws as f64;
        let p2 = counts.get(&c2).copied().unwrap_or(0) as f64 / draws as f64;
        let p3 = counts.get(&c3).copied().unwrap_or(0) as f64 / draws as f64;
        assert!((p1 - 0.70).abs() < 0.04, "expected ~0.70, got {p1}");
        assert!((p2 - 0.20).abs() < 0.04, "expected ~0.20, got {p2}");
        assert!((p3 - 0.10).abs() < 0.04, "expected ~0.10, got {p3}");

        // 2. c1 goes down: c2 (20) and c3 (10) dynamically re-normalize to 66.7% / 33.3%.
        let mut renorm = std::collections::HashMap::<Cid, usize>::new();
        for _ in 0..draws {
            let picked = select_mt_connector(&route, |c| *c != c1).unwrap();
            *renorm.entry(picked).or_default() += 1;
        }
        assert_eq!(renorm.get(&c1).copied().unwrap_or(0), 0);
        assert_eq!(renorm.get(&c4).copied().unwrap_or(0), 0);
        let r2 = renorm.get(&c2).copied().unwrap_or(0) as f64 / draws as f64;
        let r3 = renorm.get(&c3).copied().unwrap_or(0) as f64 / draws as f64;
        assert!((r2 - (2.0 / 3.0)).abs() < 0.04, "expected ~0.667, got {r2}");
        assert!((r3 - (1.0 / 3.0)).abs() < 0.04, "expected ~0.333, got {r3}");

        // 3. Only zero-weight c4 bound -> None
        assert_eq!(select_mt_connector(&route, |c| *c == c4), None);

        // 4. All unbound -> None
        assert_eq!(select_mt_connector(&route, |_| false), None);

        // 5. Large u32::MAX weights never overflow u64 sum
        let huge = MtRoute {
            order: 30,
            filters: vec![],
            kind: MtRouteKind::Weighted(vec![
                WeightedTarget::new(c1.clone(), u32::MAX),
                WeightedTarget::new(c2.clone(), u32::MAX),
            ]),
            rate: Money::ZERO,
        };
        assert!(huge.validate().is_ok());
        assert!(select_mt_connector(&huge, |_| true).is_some());

        // 6. MO weighted selection works identically
        let mo_http = MoConnectorRef::Http(c1);
        let mo_smpps = MoConnectorRef::Smpps("esme1".into());
        let mo_route = MoRoute {
            order: 10,
            filters: vec![],
            kind: MoRouteKind::Weighted(vec![
                WeightedTarget::new(mo_http.clone(), 80),
                WeightedTarget::new(mo_smpps.clone(), 20),
            ]),
        };
        assert_eq!(
            select_mo_connector(&mo_route, |r| *r == mo_smpps),
            Some(mo_smpps)
        );
        assert_eq!(select_mo_connector(&mo_route, |_| false), None);
    }

    #[test]
    fn billing_matches_jasmin_rules() {
        let rate = Money::from_micros(100_000); // 0.10

        // Billing disabled -> all zero
        let quotas = MtQuotas {
            balance: Some(Money::from_micros(5_000_000)),
            early_decrement_percent: Some(25),
            submit_sm_count: Some(100),
            ..Default::default()
        };
        let disabled = calculate_bill(rate, &quotas, 3, false);
        assert_eq!(disabled.early_per_part, Money::ZERO);
        assert_eq!(disabled.late_per_part, Money::ZERO);
        assert_eq!(disabled.decrement_sms_count, 0);
        assert_eq!(disabled.total_required_balance(), Money::ZERO);

        // Enabled with 25% early split, 3 parts
        let bill = calculate_bill(rate, &quotas, 3, true);
        assert_eq!(bill.early_per_part, Money::from_micros(25_000));
        assert_eq!(bill.late_per_part, Money::from_micros(75_000));
        assert_eq!(bill.upfront_charge(), Money::from_micros(75_000));
        assert_eq!(bill.early_charge(), Money::from_micros(75_000));
        assert_eq!(bill.late_charge(), Money::from_micros(225_000));
        assert_eq!(bill.settlement_per_part(), Money::from_micros(75_000));
        assert_eq!(bill.total_required_balance(), Money::from_micros(300_000));
        assert_eq!(bill.total_charge(), Money::from_micros(300_000));
        assert_eq!(
            bill.early_charge() + bill.late_charge(),
            bill.total_charge()
        );
        assert_eq!(bill.decrement_sms_count, 3);

        // Odd per-part rate & 33% early split: early_charge + late_charge == total_charge
        let odd_rate = Money::from_micros(333_333);
        let odd_quotas = MtQuotas {
            balance: Some(Money::from_micros(10_000_000)),
            early_decrement_percent: Some(33),
            submit_sm_count: Some(10),
            ..Default::default()
        };
        let odd_bill = calculate_bill(odd_rate, &odd_quotas, 5, true);
        assert_eq!(
            odd_bill.early_charge() + odd_bill.late_charge(),
            odd_bill.total_charge()
        );
        assert_eq!(odd_bill.total_charge(), Money::from_micros(333_333 * 5));
        assert_eq!(
            odd_bill.late_charge(),
            odd_bill.settlement_per_part().checked_mul_parts(5).unwrap()
        );

        // 100% upfront (early_decrement_percent = None) -> late_charge is ZERO
        let full_upfront_quotas = MtQuotas {
            balance: Some(Money::from_micros(5_000_000)),
            early_decrement_percent: None,
            submit_sm_count: Some(10),
            ..Default::default()
        };
        let full_bill = calculate_bill(rate, &full_upfront_quotas, 2, true);
        assert_eq!(full_bill.early_charge(), Money::from_micros(200_000));
        assert_eq!(full_bill.late_charge(), Money::ZERO);
        assert_eq!(full_bill.total_charge(), Money::from_micros(200_000));

        // Zero rate still decrements submit_sm_count
        let zero_rate = calculate_bill(Money::ZERO, &quotas, 2, true);
        assert_eq!(zero_rate.early_per_part, Money::ZERO);
        assert_eq!(zero_rate.late_per_part, Money::ZERO);
        assert_eq!(zero_rate.decrement_sms_count, 2);

        // Balance None -> no monetary charge, still decrements sms_count
        let count_only = MtQuotas {
            balance: None,
            early_decrement_percent: Some(50),
            submit_sm_count: Some(50),
            ..Default::default()
        };
        let b_count = calculate_bill(rate, &count_only, 4, true);
        assert_eq!(b_count.total_required_balance(), Money::ZERO);
        assert_eq!(b_count.decrement_sms_count, 4);
    }

    #[test]
    fn snapshot_store_atomic_swap() {
        let store = SnapshotStore::default();
        assert_eq!(store.load().version, 0);

        let mut next = GatewaySnapshot::empty();
        next.version = 42;
        store.swap(Arc::new(next));
        assert_eq!(store.load().version, 42);
    }

    #[test]
    fn interceptor_table_descending_order_with_default() {
        let rules = vec![
            InterceptorRule {
                order: 0,
                filters: vec![],
                url: "http://default".into(),
                timeout_ms: 200,
                fail_open: true,
            },
            InterceptorRule {
                order: 50,
                filters: vec![FilterDef::Tag("otp".into())],
                url: "http://otp".into(),
                timeout_ms: 100,
                fail_open: false,
            },
        ];
        let table = CompiledTable::compile(rules).unwrap();
        let mut mt = sample_mt();
        assert_eq!(
            table.resolve(&FilterContext::from_mt(&mt)).unwrap().url,
            "http://otp"
        );
        mt.tags.clear();
        assert_eq!(
            table.resolve(&FilterContext::from_mt(&mt)).unwrap().url,
            "http://default"
        );
    }

    // --- Proptest equivalence suite (5,000+ randomized route tables & messages) ---

    fn arb_uid() -> impl Strategy<Value = Uid> {
        prop_oneof![
            Just(Uid::new_unchecked("u1")),
            Just(Uid::new_unchecked("u2")),
            Just(Uid::new_unchecked("u3")),
            Just(Uid::new_unchecked("u4")),
        ]
    }

    fn arb_gid() -> impl Strategy<Value = Gid> {
        prop_oneof![
            Just(Gid::new_unchecked("g1")),
            Just(Gid::new_unchecked("g2")),
            Just(Gid::new_unchecked("g3")),
        ]
    }

    fn arb_cid() -> impl Strategy<Value = Cid> {
        prop_oneof![
            Just(Cid::new_unchecked("smpp_01")),
            Just(Cid::new_unchecked("smpp_02")),
            Just(Cid::new_unchecked("smpp_03")),
        ]
    }

    fn arb_tag() -> impl Strategy<Value = CompactString> {
        prop_oneof![
            Just(CompactString::new("otp")),
            Just(CompactString::new("vip")),
            Just(CompactString::new("promo")),
            Just(CompactString::new("trans")),
        ]
    }

    fn arb_digit_prefix() -> impl Strategy<Value = CompactString> {
        prop_oneof![
            Just(CompactString::new("62")),
            Just(CompactString::new("628")),
            Just(CompactString::new("6281")),
            Just(CompactString::new("62811")),
            Just(CompactString::new("62812")),
            Just(CompactString::new("65")),
            Just(CompactString::new("1")),
            Just(CompactString::new("447")),
        ]
    }

    fn arb_dst_regex() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("^628.*".into()),
            Just(r"^6281\d+$".into()),
            Just("^628?".into()),
            Just("^628|659".into()),
            Just("^(62|65)8".into()),
            Just(r"^\+628".into()),
            Just(".*123$".into()),
            Just("62811".into()),
        ]
    }

    fn arb_src_regex() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("^ACME.*".into()),
            Just("^AC.*".into()),
            Just("^BANK|OTP".into()),
            Just("(?i)acme".into()),
            Just("INFO".into()),
            Just(".*OTP$".into()),
        ]
    }

    fn arb_msg_regex() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("OTP".into()),
            Just("^Hello".into()),
            Just(".*1234".into()),
            Just("(?i)stop".into()),
            Just(".*".into()),
        ]
    }

    fn arb_leaf_filter() -> impl Strategy<Value = FilterDef> {
        prop_oneof![
            Just(FilterDef::Transparent),
            arb_uid().prop_map(FilterDef::User),
            arb_gid().prop_map(FilterDef::Group),
            arb_cid().prop_map(FilterDef::Connector),
            arb_tag().prop_map(FilterDef::Tag),
            arb_dst_regex().prop_map(FilterDef::DestinationAddr),
            arb_src_regex().prop_map(FilterDef::SourceAddr),
            arb_msg_regex().prop_map(FilterDef::ShortMessage),
            (1u32..=20, 1u32..=20).prop_map(|(a, b)| {
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                FilterDef::DateInterval {
                    start: NaiveDate::from_ymd_opt(2026, 12, lo).unwrap(),
                    end: NaiveDate::from_ymd_opt(2026, 12, hi).unwrap(),
                }
            }),
            // Generate both normal (start <= end) and midnight-wrapping (start > end) intervals
            (0u32..24, 0u32..24).prop_map(|(start_h, end_h)| FilterDef::TimeInterval {
                start: NaiveTime::from_hms_opt(start_h, 0, 0).unwrap(),
                end: NaiveTime::from_hms_opt(end_h, 59, 59).unwrap(),
            }),
            prop::collection::vec(
                prop_oneof![
                    arb_digit_prefix(),
                    Just(CompactString::new("+628")),
                    Just(CompactString::new("")),
                ],
                0..=3,
            )
            .prop_map(FilterDef::PrefixList),
            (prop::option::of(0usize..=10), prop::option::of(5usize..=30))
                .prop_map(|(min, max)| FilterDef::Length { min, max }),
            prop::collection::vec(prop_oneof![Just(0u8), Just(4u8), Just(8u8)], 0..=3)
                .prop_map(FilterDef::DataCoding),
            (
                prop_oneof![Just(0x1400u16), Just(0x1401u16)],
                prop_oneof![
                    Just(None),
                    Just(Some("deadbeef".into())),
                    Just(Some("0102".into())),
                ]
            )
                .prop_map(|(tag, value_hex)| FilterDef::Tlv { tag, value_hex }),
            prop_oneof![
                prop_oneof![Just(0u64), Just(5u64), Just(100u64)].prop_map(|n| {
                    FilterDef::QuotaThreshold {
                        submit_sm_count_lte: Some(n),
                        balance_micros_lte: None,
                    }
                }),
                prop_oneof![Just(0i64), Just(1_000_000i64), Just(10_000_000i64)].prop_map(|b| {
                    FilterDef::QuotaThreshold {
                        submit_sm_count_lte: None,
                        balance_micros_lte: Some(b),
                    }
                }),
                (
                    prop_oneof![Just(5u64), Just(50u64)],
                    prop_oneof![Just(1_000_000i64), Just(5_000_000i64)],
                )
                    .prop_map(|(n, b)| FilterDef::QuotaThreshold {
                        submit_sm_count_lte: Some(n),
                        balance_micros_lte: Some(b),
                    }),
            ],
        ]
    }

    fn arb_filter() -> impl Strategy<Value = FilterDef> {
        arb_leaf_filter().prop_recursive(2, 8, 3, |inner| {
            prop_oneof![
                inner.clone().prop_map(|f| FilterDef::Not(Box::new(f))),
                prop::collection::vec(inner, 0..=3).prop_map(FilterDef::Any),
            ]
        })
    }

    fn arb_mt_routes() -> impl Strategy<Value = Vec<MtRoute>> {
        (
            prop::collection::vec(
                (
                    1u32..=1000,
                    prop::collection::vec(arb_filter(), 0..=4),
                    arb_cid(),
                ),
                0..=25,
            ),
            any::<bool>(),
        )
            .prop_map(|(specs, include_default)| {
                let mut seen_orders = HashSet::new();
                let mut routes = Vec::new();
                for (order, filters, cid) in specs {
                    if seen_orders.insert(order) {
                        routes.push(MtRoute {
                            order,
                            filters,
                            kind: MtRouteKind::Static(cid),
                            rate: Money::from_micros(i64::from(order) * 100),
                        });
                    }
                }
                if include_default {
                    routes.push(MtRoute {
                        order: 0,
                        filters: vec![],
                        kind: MtRouteKind::Default(Cid::new_unchecked("smpp_01")),
                        rate: Money::ZERO,
                    });
                }
                routes
            })
    }

    fn arb_mt_message() -> impl Strategy<Value = RoutableMt> {
        (
            arb_uid(),
            arb_gid(),
            prop_oneof![
                Just(CompactString::new("ACME-OTP")),
                Just(CompactString::new("AC-TEST")),
                Just(CompactString::new("BANK")),
                Just(CompactString::new("OTP")),
                Just(CompactString::new("acme")),
                Just(CompactString::new("INFO")),
                Just(CompactString::new("OTHER")),
            ],
            prop_oneof![
                Just(CompactString::new("628111234567")),
                Just(CompactString::new("628129999123")),
                Just(CompactString::new("62855111")),
                Just(CompactString::new("629999")),
                Just(CompactString::new("65812345")),
                Just(CompactString::new("65912345")),
                Just(CompactString::new("+6281112345")),
                Just(CompactString::new("14155551234")),
                Just(CompactString::new("447700900123")),
                Just(CompactString::new("abc123")),
            ],
            prop_oneof![
                Just(Bytes::from_static(b"OTP 1234")),
                Just(Bytes::from_static(b"Hello world 1234")),
                Just(Bytes::from_static(b"STOP")),
                Just(Bytes::from_static(&[0x00, b'O', 0x00, b'T', 0x00, b'P'])),
                Just(Bytes::from_static(&[0x00, b'O', b'T', b'P', 0x1B, 0x65])),
                Just(Bytes::from_static(&[0xFF, 0xFE, b'O', b'T', b'P'])),
                Just(Bytes::from_static(b"")),
            ],
            prop_oneof![Just(0u8), Just(4u8), Just(8u8)],
            prop::collection::vec(arb_tag(), 0..=3),
            prop::option::of(prop_oneof![
                Just(CustomTlv {
                    tag: 0x1400,
                    value_type: TlvValueType::OctetString,
                    value: Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]),
                }),
                Just(CustomTlv {
                    tag: 0x1401,
                    value_type: TlvValueType::OctetString,
                    value: Bytes::from_static(&[0x01, 0x02]),
                }),
            ]),
            (1u32..=20, 0u32..24, 0u32..60),
        )
            .prop_map(
                |(uid, gid, src, dst, msg, dcs, tags, tlv, (day, hour, min))| {
                    let datetime: DateTime<Utc> =
                        Utc.with_ymd_and_hms(2026, 12, day, hour, min, 0).unwrap();
                    let mut custom_tlvs = SmallVec::new();
                    if let Some(t) = tlv {
                        custom_tlvs.push(t);
                    }
                    RoutableMt {
                        uid,
                        gid,
                        username: CompactString::new("user"),
                        source_addr: src,
                        destination_addr: dst,
                        short_message: msg,
                        data_coding: dcs,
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
                        tags: SmallVec::from_vec(tags),
                        custom_tlvs,
                        locks: PduParamLocks::empty(),
                        datetime,
                    }
                },
            )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(5000))]

        #[test]
        fn compiled_mt_table_matches_naive_jasmin_evaluator(
            routes in arb_mt_routes(),
            mt in arb_mt_message(),
            user_balance_micros in prop::option::of(prop_oneof![
                Just(-100_000i64),
                Just(0i64),
                Just(500_000i64),
                Just(1_000_000i64),
                Just(5_000_000i64),
                Just(20_000_000i64),
            ]),
            user_submit_sm_count in prop::option::of(prop_oneof![
                Just(0u64),
                Just(5u64),
                Just(25u64),
                Just(100u64),
                Just(500u64),
            ]),
        ) {
            let table = CompiledTable::compile(routes.clone()).expect("valid generated routes");
            let mut ctx = FilterContext::from_mt(&mt);
            ctx.user_balance_micros = user_balance_micros;
            ctx.user_submit_sm_count = user_submit_sm_count;

            let actual = table.resolve(&ctx);
            let expected = resolve_naive(&routes, &ctx);

            prop_assert_eq!(actual, expected);
        }
    }

    fn arb_mo_routes() -> impl Strategy<Value = Vec<MoRoute>> {
        (
            prop::collection::vec(
                (
                    1u32..=500,
                    prop::collection::vec(arb_filter(), 0..=3),
                    arb_cid(),
                ),
                0..=20,
            ),
            any::<bool>(),
        )
            .prop_map(|(specs, include_default)| {
                let mut seen = HashSet::new();
                let mut routes = Vec::new();
                for (order, filters, cid) in specs {
                    if seen.insert(order) {
                        routes.push(MoRoute {
                            order,
                            filters,
                            kind: MoRouteKind::Static(MoConnectorRef::Http(cid)),
                        });
                    }
                }
                if include_default {
                    routes.push(MoRoute {
                        order: 0,
                        filters: vec![],
                        kind: MoRouteKind::Default(MoConnectorRef::Http(Cid::new_unchecked(
                            "smpp_01",
                        ))),
                    });
                }
                routes
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn compiled_mo_table_matches_naive_jasmin_evaluator(
            routes in arb_mo_routes(),
            cid in arb_cid(),
            mt in arb_mt_message(),
        ) {
            let mo = RoutableMo {
                cid,
                source_addr: mt.source_addr,
                destination_addr: mt.destination_addr,
                short_message: mt.short_message,
                data_coding: mt.data_coding,
                esm_class: 0,
                priority_flag: 0,
                validity_period: None,
                source_addr_ton: 1,
                source_addr_npi: 1,
                dest_addr_ton: 1,
                dest_addr_npi: 1,
                tags: mt.tags,
                custom_tlvs: mt.custom_tlvs,
                datetime: mt.datetime,
            };
            let table = CompiledTable::compile(routes.clone()).expect("valid MO routes");
            let ctx = FilterContext::from_mo(&mo);

            let actual = table.resolve(&ctx);
            let expected = resolve_naive(&routes, &ctx);

            prop_assert_eq!(actual, expected);
        }
    }
}
