pub mod auth;
pub mod connector;
pub mod error;
pub mod group;
pub mod ids;
pub mod money;
pub mod routable;
pub mod trace;
pub mod user;

pub use auth::{AuthCache, AuthSuccess};
pub use connector::{
    BindMode, CustomTlv, DlrMsgIdBase, HttpConnector, HttpMethod, MoConnectorRef, SmppClientConfig,
    SmppTlsConfig, TlvRule, TlvValueType, detect_ton_npi,
};
pub use error::{GatewayError, smpp_status};
pub use group::Group;
pub use ids::{Cid, Fid, Gid, IdError, Uid, validate_username};
pub use money::Money;
pub use routable::{DlrLevel, PduParamLocks, RoutableMo, RoutableMt};
pub use trace::{TRACEPARENT_HEADER, TraceContext};
pub use user::{
    CompiledValueFilters, MtAuthorizations, MtCredential, MtDefaults, MtQuotas, MtValueFilters,
    PasswordHash, SmppsCredential, User,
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
    }
}
