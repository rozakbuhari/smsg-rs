use crate::ids::{Gid, Uid};
use crate::money::Money;
#[cfg(feature = "runtime")]
use argon2::password_hash::SaltString;
#[cfg(feature = "runtime")]
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use compact_str::CompactString;
use ipnet::IpNet;
#[cfg(feature = "runtime")]
use md5::{Digest, Md5};
#[cfg(feature = "runtime")]
use rand::RngCore;
#[cfg(feature = "runtime")]
use regex::bytes::Regex as BytesRegex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
#[cfg(feature = "runtime")]
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasswordHash {
    Argon2id(String),
    LegacyMd5([u8; 16]),
}

impl PasswordHash {
    #[cfg(feature = "runtime")]
    pub fn hash_argon2(plain: &str) -> Result<Self, argon2::password_hash::Error> {
        let mut raw_salt = [0u8; 16];
        rand::rng().fill_bytes(&mut raw_salt);
        let salt = SaltString::encode_b64(&raw_salt)?;
        let hash = Argon2::default()
            .hash_password(plain.as_bytes(), &salt)?
            .to_string();
        Ok(Self::Argon2id(hash))
    }

    #[cfg(feature = "runtime")]
    pub fn from_legacy_md5_plain(plain: &str) -> Self {
        let digest: [u8; 16] = Md5::digest(plain.as_bytes()).into();
        Self::LegacyMd5(digest)
    }

    pub fn from_legacy_md5_hex(hex_str: &str) -> Option<Self> {
        let bytes = hex::decode(hex_str).ok()?;
        let arr: [u8; 16] = bytes.try_into().ok()?;
        Some(Self::LegacyMd5(arr))
    }

    pub fn is_legacy_md5(&self) -> bool {
        matches!(self, Self::LegacyMd5(_))
    }

    #[cfg(feature = "runtime")]
    pub fn verify(&self, plain: &str) -> bool {
        match self {
            Self::Argon2id(phc) => {
                let Ok(parsed) = argon2::PasswordHash::new(phc) else {
                    return false;
                };
                Argon2::default()
                    .verify_password(plain.as_bytes(), &parsed)
                    .is_ok()
            }
            Self::LegacyMd5(expected) => {
                let actual: [u8; 16] = Md5::digest(plain.as_bytes()).into();
                bool::from(actual.ct_eq(expected))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtAuthorizations {
    pub http_send: bool,
    pub http_bulk: bool,
    pub http_balance: bool,
    pub http_rate: bool,
    pub smpps_send: bool,
    pub http_long_content: bool,
    pub set_dlr_level: bool,
    pub http_set_dlr_method: bool,
    pub set_source_address: bool,
    pub set_priority: bool,
    pub set_validity_period: bool,
    pub set_hex_content: bool,
    pub set_schedule_delivery_time: bool,
}

impl Default for MtAuthorizations {
    fn default() -> Self {
        Self {
            http_send: true,
            http_bulk: false,
            http_balance: true,
            http_rate: true,
            smpps_send: true,
            http_long_content: true,
            set_dlr_level: true,
            http_set_dlr_method: true,
            set_source_address: true,
            set_priority: true,
            set_validity_period: true,
            set_hex_content: true,
            set_schedule_delivery_time: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtValueFilters {
    pub destination_address: String,
    pub source_address: String,
    pub priority: String,
    pub validity_period: String,
    pub content: String,
}

impl Default for MtValueFilters {
    fn default() -> Self {
        Self {
            destination_address: ".*".to_owned(),
            source_address: ".*".to_owned(),
            priority: "^[0-3]$".to_owned(),
            validity_period: r"^\d+$".to_owned(),
            content: ".*".to_owned(),
        }
    }
}

#[cfg(feature = "runtime")]
#[derive(Debug, Clone)]
pub struct CompiledValueFilters {
    pub destination_address: Option<BytesRegex>,
    pub source_address: Option<BytesRegex>,
    pub priority: Option<BytesRegex>,
    pub validity_period: Option<BytesRegex>,
    pub content: Option<BytesRegex>,
}

#[cfg(feature = "runtime")]
fn compile_prefix_anchored(
    pattern: &str,
    default_pattern: &str,
) -> Result<Option<BytesRegex>, regex::Error> {
    if pattern == default_pattern || pattern == ".*" {
        return Ok(None);
    }
    // Jasmin uses Python `re.match` (prefix-anchored).
    let anchored = format!("^(?:{pattern})");
    Ok(Some(BytesRegex::new(&anchored)?))
}

#[cfg(feature = "runtime")]
impl MtValueFilters {
    pub fn compile(&self) -> Result<CompiledValueFilters, regex::Error> {
        Ok(CompiledValueFilters {
            destination_address: compile_prefix_anchored(&self.destination_address, ".*")?,
            source_address: compile_prefix_anchored(&self.source_address, ".*")?,
            priority: compile_prefix_anchored(&self.priority, "^[0-3]$")?,
            validity_period: compile_prefix_anchored(&self.validity_period, r"^\d+$")?,
            content: compile_prefix_anchored(&self.content, ".*")?,
        })
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtDefaults {
    pub source_address: Option<CompactString>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct MtQuotas {
    pub balance: Option<Money>,
    pub early_decrement_percent: Option<u8>,
    pub submit_sm_count: Option<u64>,
    pub http_throughput: Option<f64>,
    pub smpps_throughput: Option<f64>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct MtCredential {
    pub authorizations: MtAuthorizations,
    pub value_filters: MtValueFilters,
    pub defaults: MtDefaults,
    pub quotas: MtQuotas,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmppsCredential {
    pub bind: bool,
    pub ip_allowlist: Vec<IpNet>,
    pub max_bindings: Option<u32>,
}

impl Default for SmppsCredential {
    fn default() -> Self {
        Self {
            bind: true,
            ip_allowlist: vec![
                "0.0.0.0/0".parse().expect("valid v4 cidr"),
                "::/0".parse().expect("valid v6 cidr"),
            ],
            max_bindings: None,
        }
    }
}

impl SmppsCredential {
    /// Normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 so CIDR allowlists
    /// cannot be bypassed or broken on dual-stack sockets.
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.ip_allowlist.is_empty() {
            return false;
        }
        let normalized = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        self.ip_allowlist
            .iter()
            .any(|net| net.contains(&normalized))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct User {
    pub uid: Uid,
    pub gid: Gid,
    pub username: CompactString,
    pub password: PasswordHash,
    pub enabled: bool,
    pub auth_epoch: u64,
    pub mt: MtCredential,
    pub smpps: SmppsCredential,
}

impl User {
    pub fn new(
        uid: Uid,
        gid: Gid,
        username: impl Into<CompactString>,
        password: PasswordHash,
    ) -> Self {
        Self {
            uid,
            gid,
            username: username.into(),
            password,
            enabled: true,
            auth_epoch: 1,
            mt: MtCredential::default(),
            smpps: SmppsCredential::default(),
        }
    }

    /// Returns a redacted Admin/API view of this user with `password` (`PasswordHash`) omitted.
    pub fn redacted(&self) -> RedactedUser {
        RedactedUser::from(self)
    }
}

/// Redacted public/admin API view of [`User`] that omits `password` (`PasswordHash`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedUser {
    pub uid: Uid,
    pub gid: Gid,
    pub username: CompactString,
    pub enabled: bool,
    pub auth_epoch: u64,
    pub mt: MtCredential,
    pub smpps: SmppsCredential,
}

impl From<&User> for RedactedUser {
    fn from(user: &User) -> Self {
        Self {
            uid: user.uid.clone(),
            gid: user.gid.clone(),
            username: user.username.clone(),
            enabled: user.enabled,
            auth_epoch: user.auth_epoch,
            mt: user.mt.clone(),
            smpps: user.smpps.clone(),
        }
    }
}

impl From<User> for RedactedUser {
    fn from(user: User) -> Self {
        Self {
            uid: user.uid,
            gid: user.gid,
            username: user.username,
            enabled: user.enabled,
            auth_epoch: user.auth_epoch,
            mt: user.mt,
            smpps: user.smpps,
        }
    }
}
