#[cfg(feature = "runtime")]
pub mod auth;
pub mod connector;
pub mod error;
pub mod group;
pub mod ids;
pub mod money;
pub mod proxy;
pub mod routable;
#[cfg(feature = "runtime")]
pub mod trace;
pub mod user;

#[cfg(feature = "runtime")]
pub use auth::{
    AuthCache, AuthSuccess, DEFAULT_ARGON_WAIT_TIMEOUT, DEFAULT_LOCKOUT_DURATION,
    MAX_AUTH_PASSWORD_BYTES, MAX_LOCKOUT_MULTIPLIER, normalize_auth_ip,
};
pub use connector::{
    AddressValidationError, BindMode, CustomTlv, DlrMsgIdBase, HttpConnector, HttpMethod,
    MAX_ALPHANUMERIC_SENDER_SEPTETS, MAX_SMPP_ADDR_OCTETS, MoConnectorRef,
    RedactedSmppClientConfig, SMPP_INTERFACE_VERSION_3_4, SMPP_INTERFACE_VERSION_5_0,
    SmppClientConfig, SmppTlsConfig, TlvRule, TlvValueType, deserialize_opt_smpp_interface_version,
    detect_and_normalize_ton_npi, detect_ton_npi, gsm7_septet_len, normalize_wire_address,
    parse_smpp_interface_version_str, resolve_address_ton_npi, strip_e164_plus,
    validate_smpp_address, validate_smpp_interface_version,
};
pub use error::{GatewayError, smpp_status};
pub use group::Group;
pub use ids::{Cid, Fid, Gid, IdError, Uid, validate_username};
pub use money::{BillingPolicy, Money, default_refund_on_permanent_failure};
pub use proxy::{
    canonical_ip, extract_forwarded_client_ip, is_trusted_proxy, parse_forwarded_ip_token,
};
pub use routable::{DlrLevel, PduParamLocks, RoutableMo, RoutableMt};
#[cfg(feature = "runtime")]
pub use trace::{TRACEPARENT_HEADER, TraceContext};
#[cfg(feature = "runtime")]
pub use user::CompiledValueFilters;
pub use user::{
    MtAuthorizations, MtCredential, MtDefaults, MtQuotas, MtValueFilters, PasswordHash,
    RedactedUser, SmppsCredential, User,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn id_validation_matches_jasmin_rules() {
        assert!(Uid::new("u1").is_ok());
        assert!(Uid::new("user_01-ok").is_ok());
        assert!(Uid::new("").is_err());
        assert!(Uid::new("a".repeat(17)).is_err());
        assert!(Cid::new("ab").is_err());
        assert!(Cid::new("smpp_01").is_ok());
        assert!(Cid::new("a".repeat(26)).is_err());
        assert!(validate_username("esme_1").is_ok());
        assert!(validate_username("bad user").is_err());
    }

    #[test]
    fn money_early_late_split_exact() {
        let rate = Money::from_f64_rounded(1.0);
        assert_eq!(rate.split_early_late(None), (rate, Money::ZERO));
        assert_eq!(
            rate.split_early_late(Some(10)),
            (Money::from_micros(100_000), Money::from_micros(900_000))
        );
        let odd = Money::from_micros(333_333);
        let (e, l) = odd.split_early_late(Some(33));
        assert_eq!(e + l, odd);
    }

    #[test]
    fn ip_allowlist_normalizes_ipv4_mapped_ipv6() {
        let cred = SmppsCredential {
            bind: true,
            ip_allowlist: vec!["10.0.0.0/8".parse().unwrap()],
            max_bindings: None,
        };
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        let denied: IpAddr = "::ffff:192.168.1.1".parse().unwrap();
        assert!(cred.is_ip_allowed(mapped));
        assert!(!cred.is_ip_allowed(denied));
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn auth_cache_respects_epoch_and_group_disable() {
        let cache = AuthCache::default();
        let uid = Uid::new("u1").unwrap();
        let gid = Gid::new("g1").unwrap();
        let mut user = User::new(
            uid.clone(),
            gid,
            "alice",
            PasswordHash::from_legacy_md5_plain("secret"),
        );

        let ok = cache.verify(&user, true, "secret", None).await;
        assert_eq!(
            ok,
            Some(AuthSuccess {
                uid: uid.clone(),
                needs_md5_upgrade: true
            })
        );
        // Fast cached hit works
        assert!(cache.try_verify_cached(&user, true, "secret").is_some());
        // Group disable invalidates immediately (0ms lag)
        assert!(cache.try_verify_cached(&user, false, "secret").is_none());
        // Auth epoch bump invalidates immediately
        user.auth_epoch += 1;
        assert!(cache.try_verify_cached(&user, true, "secret").is_none());
    }

    #[test]
    fn detect_ton_npi_rules_cover_alphanumeric_international_and_national() {
        assert_eq!(detect_ton_npi(""), (0, 0));
        // Alphanumeric Sender IDs -> (5, 0) Alphanumeric / Unknown
        assert_eq!(detect_ton_npi("ACME"), (5, 0));
        assert_eq!(detect_ton_npi("Bank123"), (5, 0));
        assert_eq!(detect_ton_npi("ACME-OTP"), (5, 0));
        assert_eq!(detect_ton_npi("+ACME"), (5, 0));
        assert_eq!(detect_ton_npi("+"), (5, 0));
        // Leading '+' with digits -> (1, 1) International / ISDN
        assert_eq!(detect_ton_npi("+628123456789"), (1, 1));
        assert_eq!(detect_ton_npi("+14155551234"), (1, 1));
        assert_eq!(detect_ton_npi("+12345"), (1, 1));
        // Pure digits >= 7 without leading '0' -> (1, 1) International / ISDN
        assert_eq!(detect_ton_npi("628123456789"), (1, 1));
        assert_eq!(detect_ton_npi("14155551234"), (1, 1));
        assert_eq!(detect_ton_npi("6281234"), (1, 1));
        // Short codes <= 6 digits and national 0-prefixed -> (2, 1) National / ISDN
        assert_eq!(detect_ton_npi("12345"), (2, 1));
        assert_eq!(detect_ton_npi("9988"), (2, 1));
        assert_eq!(detect_ton_npi("123456"), (2, 1));
        assert_eq!(detect_ton_npi("08123456789"), (2, 1));
    }

    #[test]
    fn smpp_client_config_auto_detect_ton_npi_defaults_false() {
        let cfg = SmppClientConfig::new(Cid::new("smpp_01").unwrap(), "127.0.0.1", 2775);
        assert!(!cfg.auto_detect_ton_npi);
        assert!(cfg.send_more_messages_to_send);
        assert!(cfg.apply_ton_npi_on_unknown);
    }

    #[test]
    fn smpp_client_config_new_flags_serde_default_true() {
        let cfg = SmppClientConfig::new(Cid::new("smpp_01").unwrap(), "127.0.0.1", 2775);
        let mut val = serde_json::to_value(&cfg).unwrap();
        let obj = val.as_object_mut().unwrap();
        obj.remove("send_more_messages_to_send");
        obj.remove("apply_ton_npi_on_unknown");

        let decoded: SmppClientConfig = serde_json::from_value(val).unwrap();
        assert!(decoded.send_more_messages_to_send);
        assert!(decoded.apply_ton_npi_on_unknown);

        let mut val_false = serde_json::to_value(&cfg).unwrap();
        val_false["send_more_messages_to_send"] = serde_json::json!(false);
        val_false["apply_ton_npi_on_unknown"] = serde_json::json!(false);
        let decoded_false: SmppClientConfig = serde_json::from_value(val_false).unwrap();
        assert!(!decoded_false.send_more_messages_to_send);
        assert!(!decoded_false.apply_ton_npi_on_unknown);
    }

    #[test]
    fn address_normalization_and_validation_rules() {
        // E.164 leading '+' stripping
        assert_eq!(strip_e164_plus("+628123456789"), "628123456789");
        assert_eq!(strip_e164_plus("628123456789"), "628123456789");
        assert_eq!(strip_e164_plus("+ACME"), "+ACME");
        assert_eq!(strip_e164_plus("+"), "+");

        // normalize_wire_address strips '+' only for TON=1 E.164 digits
        assert_eq!(normalize_wire_address("+628123456789", 1), "628123456789");
        assert_eq!(normalize_wire_address("+628123456789", 5), "+628123456789");

        // detect_and_normalize_ton_npi strips '+' when detecting (1, 1)
        assert_eq!(detect_and_normalize_ton_npi(""), ("", 0, 0));
        assert_eq!(
            detect_and_normalize_ton_npi("+628123456789"),
            ("628123456789", 1, 1)
        );
        assert_eq!(
            detect_and_normalize_ton_npi("628123456789"),
            ("628123456789", 1, 1)
        );
        assert_eq!(detect_and_normalize_ton_npi("9988"), ("9988", 2, 1));
        assert_eq!(detect_and_normalize_ton_npi("ACME-OTP"), ("ACME-OTP", 5, 0));

        // Empty source_addr resolves to (0, 0), never (2, 1)
        assert_eq!(resolve_address_ton_npi("", 2, 1, false), ("", 0, 0));
        assert_eq!(resolve_address_ton_npi("", 2, 1, true), ("", 0, 0));
        assert_eq!(
            resolve_address_ton_npi("+628123456789", 1, 1, false),
            ("628123456789", 1, 1)
        );
        assert_eq!(resolve_address_ton_npi("ACME", 2, 1, true), ("ACME", 5, 0));

        // Validation: empty, NUL, 20-octet cap, TON=5 11-septet GSM-7 rules
        assert!(validate_smpp_address("", 0, true).is_ok());
        assert_eq!(
            validate_smpp_address("", 1, false),
            Err(AddressValidationError::Empty)
        );
        assert_eq!(
            validate_smpp_address("628\x00123", 1, false),
            Err(AddressValidationError::ContainsNul)
        );
        assert!(validate_smpp_address(&"1".repeat(20), 1, false).is_ok());
        assert_eq!(
            validate_smpp_address(&"1".repeat(21), 1, false),
            Err(AddressValidationError::TooLong { len: 21, max: 20 })
        );

        // TON=5 alphanumeric sender validation
        assert_eq!(gsm7_septet_len("ACME-OTP-01"), Ok(11));
        assert!(validate_smpp_address("ACME-OTP-01", 5, true).is_ok());
        assert_eq!(
            validate_smpp_address("ACME-OTP-012", 5, true),
            Err(AddressValidationError::AlphanumericTooLong {
                septets: 12,
                max: 11
            })
        );
        // Extension char '€' counts as 2 septets
        assert_eq!(gsm7_septet_len("BANK€12345"), Ok(11));
        assert!(validate_smpp_address("BANK€12345", 5, true).is_ok());
        assert_eq!(
            validate_smpp_address("BANK€123456", 5, true),
            Err(AddressValidationError::AlphanumericTooLong {
                septets: 12,
                max: 11
            })
        );
        // Non-GSM-7 char rejected on TON=5
        assert_eq!(
            validate_smpp_address("BANK🚀", 5, true),
            Err(AddressValidationError::AlphanumericNonGsm7 {
                ch: '🚀',
                code: '🚀' as u32
            })
        );
    }

    #[test]
    fn billing_policy_defaults_refund_on_permanent_failure_true() {
        assert!(default_refund_on_permanent_failure());
        assert!(BillingPolicy::default().refund_on_permanent_failure);

        let from_empty: BillingPolicy = serde_json::from_str("{}").unwrap();
        assert!(from_empty.refund_on_permanent_failure);

        let opt_out: BillingPolicy =
            serde_json::from_str(r#"{"refund_on_permanent_failure":false}"#).unwrap();
        assert!(!opt_out.refund_on_permanent_failure);
    }

    #[test]
    fn pdu_param_locks_supports_source_and_destination_addr() {
        assert_eq!(
            PduParamLocks::from_param_name("source_addr"),
            Some(PduParamLocks::SOURCE_ADDR)
        );
        assert_eq!(
            PduParamLocks::from_param_name("destination_addr"),
            Some(PduParamLocks::DESTINATION_ADDR)
        );
        assert_eq!(
            PduParamLocks::from_param_name("source_addr_ton"),
            Some(PduParamLocks::SOURCE_ADDR_TON)
        );
        assert_eq!(PduParamLocks::from_param_name("nonexistent_param"), None);

        let locks = PduParamLocks::SOURCE_ADDR | PduParamLocks::DESTINATION_ADDR;
        assert!(locks.contains(PduParamLocks::SOURCE_ADDR));
        assert!(locks.contains(PduParamLocks::DESTINATION_ADDR));
        assert!(!locks.contains(PduParamLocks::VALIDITY_PERIOD));
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn redacted_user_and_connector_dtos_omit_secrets() {
        let uid = Uid::new("u1").unwrap();
        let gid = Gid::new("g1").unwrap();
        let user = User::new(
            uid,
            gid,
            "alice",
            PasswordHash::from_legacy_md5_plain("top-secret-pass"),
        );

        // Raw User still round-trips PasswordHash for internal persistence
        let raw_user_json = serde_json::to_string(&user).unwrap();
        assert!(raw_user_json.contains("password"));
        let decoded_user: User = serde_json::from_str(&raw_user_json).unwrap();
        assert_eq!(decoded_user, user);

        // RedactedUser omits password entirely
        let redacted_user = user.redacted();
        assert_eq!(RedactedUser::from(&user), redacted_user);
        let redacted_user_val = serde_json::to_value(&redacted_user).unwrap();
        assert!(redacted_user_val.get("password").is_none());
        assert_eq!(redacted_user_val["username"], "alice");
        assert_eq!(redacted_user_val["uid"], "u1");

        // SmppClientConfig raw round-trip vs RedactedSmppClientConfig
        let mut cfg = SmppClientConfig::new(Cid::new("smpp_01").unwrap(), "127.0.0.1", 2775);
        cfg.password = compact_str::CompactString::new("carrier-s3cr3t!");
        let raw_cfg_json = serde_json::to_string(&cfg).unwrap();
        assert!(raw_cfg_json.contains("carrier-s3cr3t!"));

        let redacted_cfg = cfg.redacted();
        assert_eq!(RedactedSmppClientConfig::from(&cfg), redacted_cfg);
        assert!(redacted_cfg.password_set);
        let redacted_cfg_json = serde_json::to_string(&redacted_cfg).unwrap();
        assert!(!redacted_cfg_json.contains("carrier-s3cr3t!"));
        let redacted_cfg_val = serde_json::to_value(&redacted_cfg).unwrap();
        assert!(redacted_cfg_val.get("password").is_none());
        assert_eq!(redacted_cfg_val["password_set"], true);

        cfg.password = compact_str::CompactString::default();
        assert!(!cfg.redacted().password_set);
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn auth_cache_throttles_unknown_probes_with_exponential_lockout() {
        use std::time::Duration;

        assert_eq!(DEFAULT_LOCKOUT_DURATION, Duration::from_secs(30));

        let cache = AuthCache::with_lockout(100, 2, 2, Duration::from_millis(60));
        let ip: IpAddr = "203.0.113.10".parse().unwrap();

        assert!(!cache.is_ip_blocked(ip));
        // 2 failures allowed within quota/sec
        assert!(!cache.record_auth_failure(ip));
        assert!(!cache.record_auth_failure(ip));
        // 3rd trips 1st strike (60ms lockout)
        assert!(cache.record_auth_failure(ip));
        assert!(cache.is_ip_blocked(ip));

        // Even a valid user on cache miss is blocked while IP is locked out
        let user = User::new(
            Uid::new("u1").unwrap(),
            Gid::new("g1").unwrap(),
            "alice",
            PasswordHash::from_legacy_md5_plain("secret"),
        );
        assert!(
            cache
                .verify(&user, true, "secret", Some(ip))
                .await
                .is_none()
        );

        // After 1st lockout expires (~75ms), IP is unblocked
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert!(!cache.is_ip_blocked(ip));

        // Trigger 2nd strike -> 2x base_lockout (120ms)
        let mut tripped = false;
        for _ in 0..5 {
            if cache.record_auth_failure(ip) {
                tripped = true;
                break;
            }
        }
        assert!(tripped);
        assert!(cache.is_ip_blocked(ip));

        // At 75ms it MUST still be blocked (proves exponential backoff > 60ms base)
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert!(cache.is_ip_blocked(ip));

        // After full 120ms (+margin) it unblocks
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert!(!cache.is_ip_blocked(ip));
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn auth_cache_prunes_stale_failure_limiter_entries() {
        use std::net::Ipv4Addr;
        use std::time::Duration;

        // 1000 failures/sec quota -> 1ms replenishment period so entries become stale quickly.
        let cache = AuthCache::with_lockout(16, 2, 1000, Duration::from_millis(50));
        for i in 1u8..=30 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
            cache.record_auth_failure(ip);
        }
        assert!(cache.failure_limiter_len() > 0);

        tokio::time::sleep(Duration::from_millis(25)).await;
        cache.prune_failure_limiter();
        assert_eq!(cache.failure_limiter_len(), 0);
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn auth_cache_blocks_locked_out_ip_even_on_cache_hit() {
        use std::time::Duration;

        let cache = AuthCache::with_lockout(100, 2, 1, Duration::from_secs(5));
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        let user = User::new(
            Uid::new("u_hit").unwrap(),
            Gid::new("g1").unwrap(),
            "alice_hit",
            PasswordHash::from_legacy_md5_plain("secret"),
        );

        // Warm the cache first.
        assert!(
            cache
                .verify(&user, true, "secret", Some(ip))
                .await
                .is_some()
        );
        assert!(cache.try_verify_cached(&user, true, "secret").is_some());

        // Trip lockout for this IP.
        assert!(!cache.record_auth_failure(ip));
        assert!(cache.record_auth_failure(ip));
        assert!(cache.is_ip_blocked(ip));

        // Locked-out IP MUST be rejected by verify() even though the password is cached.
        assert!(
            cache
                .verify(&user, true, "secret", Some(ip))
                .await
                .is_none(),
            "locked-out IP must not bypass lockout via cache hit"
        );
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn auth_cache_normalizes_ipv4_mapped_and_ipv6_slash64() {
        use std::time::Duration;

        let cache = AuthCache::with_lockout(100, 2, 1, Duration::from_secs(5));
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.5".parse().unwrap();

        assert_eq!(normalize_auth_ip(mapped), v4);
        assert!(!cache.record_auth_failure(v4));
        assert!(cache.record_auth_failure(mapped));
        assert!(cache.is_ip_blocked(v4));
        assert!(cache.is_ip_blocked(mapped));

        // Two distinct hosts in the same IPv6 /64 share one lockout bucket.
        let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:1234:feed:beef:cafe:9999".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:abcd:5678::1".parse().unwrap();
        assert_eq!(normalize_auth_ip(v6_a), normalize_auth_ip(v6_b));
        assert_ne!(normalize_auth_ip(v6_a), normalize_auth_ip(v6_other));

        assert!(!cache.record_auth_failure(v6_a));
        assert!(cache.record_auth_failure(v6_b));
        assert!(cache.is_ip_blocked(v6_a));
        assert!(cache.is_ip_blocked(v6_b));
        assert!(!cache.is_ip_blocked(v6_other));
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn auth_cache_rejects_oversized_password_and_rechecks_lockout_after_argon_permit() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        // 1 Argon2id permit, 1 failure/sec quota so the 2nd failure locks out the IP.
        let cache = Arc::new(AuthCache::with_lockout(100, 1, 1, Duration::from_secs(5)));
        let user = Arc::new(User::new(
            Uid::new("u_argon").unwrap(),
            Gid::new("g1").unwrap(),
            "alice_argon",
            PasswordHash::hash_argon2("correct-pw").unwrap(),
        ));

        // Oversized password (> MAX_AUTH_PASSWORD_BYTES) is rejected immediately and records failure.
        let ip_big: IpAddr = "198.51.100.7".parse().unwrap();
        let huge_pw = "A".repeat(MAX_AUTH_PASSWORD_BYTES + 1);
        let t0 = Instant::now();
        assert!(
            cache
                .verify(&user, true, &huge_pw, Some(ip_big))
                .await
                .is_none()
        );
        assert!(t0.elapsed().as_millis() < 50);
        // Second oversized attempt trips lockout.
        assert!(
            cache
                .verify(&user, true, &huge_pw, Some(ip_big))
                .await
                .is_none()
        );
        assert!(cache.is_ip_blocked(ip_big));

        // Concurrent bad-password stampede: launch 20 bad logins concurrently from one IP.
        // After the first 2 complete and lock out the IP, remaining queued waiters must bail out
        // immediately on post-permit `is_ip_blocked` instead of hashing 18 more Argon2id digests.
        let ip_stampede: IpAddr = "198.51.100.8".parse().unwrap();
        let t_start = Instant::now();
        let mut handles = Vec::new();
        for i in 0..20 {
            let c = Arc::clone(&cache);
            let u = Arc::clone(&user);
            handles.push(tokio::spawn(async move {
                c.verify(&u, true, &format!("wrong-{i}"), Some(ip_stampede))
                    .await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_none());
        }
        assert!(cache.is_ip_blocked(ip_stampede));
        // 20 sequential Argon2id hashes would take ~2-4s+; with post-permit re-check only 2 run.
        assert!(
            t_start.elapsed() < Duration::from_millis(1200),
            "Argon2id stampede was not collapsed after lockout: {:?}",
            t_start.elapsed()
        );
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn auth_cache_unique_ip_flood_stays_bounded_without_quadratic_prune_storm() {
        use std::net::Ipv4Addr;
        use std::time::{Duration, Instant};

        // Small max_entries (1024 minimum cap) flooded with 4,000 distinct IPs in < 1s.
        let cache = AuthCache::with_lockout(1024, 2, 10, Duration::from_secs(5));
        let t0 = Instant::now();
        for i in 0u32..4_000 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            cache.record_auth_failure(ip);
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "4k unique IP failures took too long ({elapsed:?}); quadratic prune storm regression"
        );
        // Must already be bounded by moka's max_capacity BEFORE explicit pruning.
        assert!(
            cache.failure_limiter_len() <= 1024,
            "failure_limiter grew past max_failure_entries before prune: {}",
            cache.failure_limiter_len()
        );
        cache.prune_failure_limiter();
        assert!(
            cache.failure_limiter_len() <= 1024,
            "failure_limiter grew past max_failure_entries after prune: {}",
            cache.failure_limiter_len()
        );
    }

    #[test]
    fn smpp_client_config_interface_version_serde_and_validation() {
        let mut cfg = SmppClientConfig::new(Cid::new("smpp_v5").unwrap(), "127.0.0.1", 2775);
        assert_eq!(cfg.interface_version, None);
        assert_eq!(
            cfg.effective_interface_version(),
            SMPP_INTERFACE_VERSION_3_4
        );

        // Omitted interface_version deserializes as None -> effective 0x34
        let raw_default = serde_json::to_value(&cfg).unwrap();
        assert!(raw_default.get("interface_version").is_none());
        let decoded_default: SmppClientConfig = serde_json::from_value(raw_default).unwrap();
        assert_eq!(decoded_default.interface_version, None);
        assert_eq!(decoded_default.effective_interface_version(), 0x34);

        // Explicit 0x50 (80) and 0x34 (52) integers + string forms accepted
        for (input, expected) in [
            (serde_json::json!(0x50), Some(0x50)),
            (serde_json::json!(80), Some(0x50)),
            (serde_json::json!("5.0"), Some(0x50)),
            (serde_json::json!("0x50"), Some(0x50)),
            (serde_json::json!(0x34), Some(0x34)),
            (serde_json::json!(52), Some(0x34)),
            (serde_json::json!("3.4"), Some(0x34)),
            (serde_json::json!(null), None),
        ] {
            let mut v = serde_json::to_value(&cfg).unwrap();
            v["interface_version"] = input.clone();
            let decoded: SmppClientConfig =
                serde_json::from_value(v).unwrap_or_else(|e| panic!("failed for {input}: {e}"));
            assert_eq!(decoded.interface_version, expected);
        }

        // Invalid values rejected
        for bad in [
            serde_json::json!(0),
            serde_json::json!(0x33),
            serde_json::json!(99),
            serde_json::json!(-1),
            serde_json::json!(300),
            serde_json::json!("4.0"),
            serde_json::json!("invalid"),
        ] {
            let mut v = serde_json::to_value(&cfg).unwrap();
            v["interface_version"] = bad.clone();
            assert!(
                serde_json::from_value::<SmppClientConfig>(v).is_err(),
                "expected invalid interface_version {bad} to fail"
            );
        }

        // RedactedSmppClientConfig preserves interface_version
        cfg.interface_version = Some(SMPP_INTERFACE_VERSION_5_0);
        assert_eq!(cfg.redacted().interface_version, Some(0x50));
        assert_eq!(
            RedactedSmppClientConfig::from(cfg).interface_version,
            Some(0x50)
        );
    }
}
