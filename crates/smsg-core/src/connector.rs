use crate::ids::Cid;
use bytes::Bytes;
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum length in octets of an SMPP v3.4 `source_addr` / `destination_addr`
/// (21-octet C-octet string minus 1 NUL terminator, SMPP v3.4 §4.4.1).
pub const MAX_SMPP_ADDR_OCTETS: usize = 20;

/// Maximum length in GSM-7 septets of an alphanumeric sender address (`TON = 5`),
/// per 3GPP TS 23.040 §9.1.2.5 (10 octets packed = 11 septets).
pub const MAX_ALPHANUMERIC_SENDER_SEPTETS: usize = 11;

/// Default SMPP client `interface_version` (`0x34` = 52 = SMPP v3.4).
pub const SMPP_INTERFACE_VERSION_3_4: u8 = 0x34;

/// SMPP v5.0 `interface_version` (`0x50` = 80 = SMPP v5.0).
pub const SMPP_INTERFACE_VERSION_5_0: u8 = 0x50;

/// Validates an SMPP `interface_version` byte (accepts `0x34`/52 for v3.4 or `0x50`/80 for v5.0).
pub fn validate_smpp_interface_version(version: u8) -> Result<u8, String> {
    match version {
        SMPP_INTERFACE_VERSION_3_4 | SMPP_INTERFACE_VERSION_5_0 => Ok(version),
        other => Err(format!(
            "invalid SMPP interface_version {other:#04x} ({other}); supported values are 0x34 (52, SMPP v3.4) and 0x50 (80, SMPP v5.0)"
        )),
    }
}

/// Parses an SMPP `interface_version` from a string representation (`"3.4"`, `"0x34"`, `"52"`,
/// `"5.0"`, `"0x50"`, `"80"`).
pub fn parse_smpp_interface_version_str(raw: &str) -> Result<u8, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "3.4" | "34" | "0x34" | "52" => Ok(SMPP_INTERFACE_VERSION_3_4),
        "5.0" | "5" | "50" | "0x50" | "80" => Ok(SMPP_INTERFACE_VERSION_5_0),
        other => Err(format!(
            "invalid SMPP interface_version '{other}'; supported values are 0x34 (52 / \"3.4\") and 0x50 (80 / \"5.0\")"
        )),
    }
}

/// Serde deserializer for `Option<u8>` SMPP `interface_version`, accepting `null`, integer
/// `0x34` (`52`) / `0x50` (`80`), or string `"3.4"`/`"0x34"`/`"5.0"`/`"0x50"`, and rejecting
/// any invalid version.
pub fn deserialize_opt_smpp_interface_version<'de, D>(
    deserializer: D,
) -> Result<Option<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Visitor;

    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Option<u8>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("null, 0x34 (52, SMPP v3.4), or 0x50 (80, SMPP v5.0)")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            let byte = u8::try_from(v).map_err(|_| {
                E::custom(format!(
                    "invalid SMPP interface_version {v}; supported values are 0x34 (52) and 0x50 (80)"
                ))
            })?;
            validate_smpp_interface_version(byte)
                .map(Some)
                .map_err(E::custom)
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            let byte = u8::try_from(v).map_err(|_| {
                E::custom(format!(
                    "invalid SMPP interface_version {v}; supported values are 0x34 (52) and 0x50 (80)"
                ))
            })?;
            validate_smpp_interface_version(byte)
                .map(Some)
                .map_err(E::custom)
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            parse_smpp_interface_version_str(v)
                .map(Some)
                .map_err(E::custom)
        }
    }

    deserializer.deserialize_option(Visitor)
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindMode {
    #[default]
    Transceiver,
    Transmitter,
    Receiver,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DlrMsgIdBase {
    #[default]
    Same = 0,
    RespHexDlrDec = 1,
    RespDecDlrHex = 2,
}

impl DlrMsgIdBase {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Same),
            1 => Some(Self::RespHexDlrDec),
            2 => Some(Self::RespDecDlrHex),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TlvValueType {
    Int1,
    Int2,
    Int4,
    Int8,
    OctetString,
    COctetString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlvRule {
    pub tag: u16,
    pub value_type: TlvValueType,
    pub max_length: Option<usize>,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomTlv {
    pub tag: u16,
    pub value_type: TlvValueType,
    pub value: Bytes,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmppTlsConfig {
    pub enabled: bool,
    pub ca_path: Option<String>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub danger_accept_invalid_certs: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmppClientConfig {
    pub cid: Cid,
    pub host: String,
    pub port: u16,
    pub binds: u16,
    pub max_window: u16,
    pub tls: SmppTlsConfig,
    pub bind_mode: BindMode,
    pub username: CompactString,
    pub password: CompactString,
    pub system_type: CompactString,
    pub addr_range: Option<CompactString>,
    pub bind_ton: u8,
    pub bind_npi: u8,
    pub source_addr: Option<CompactString>,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub service_type: CompactString,
    pub esm_class: u8,
    pub protocol_id: u8,
    pub priority_flag: u8,
    pub validity_period: Option<CompactString>,
    pub replace_if_present_flag: u8,
    pub sm_default_msg_id: u8,
    pub data_coding: u8,
    pub bind_timeout_secs: u64,
    pub enquire_link_interval_secs: u64,
    pub inactivity_timeout_secs: u64,
    pub response_timeout_secs: u64,
    pub pdu_read_timeout_secs: u64,
    pub reconnect_on_loss: bool,
    pub reconnect_on_loss_delay_secs: u64,
    pub reconnect_on_failure: bool,
    pub reconnect_on_failure_delay_secs: u64,
    /// 0.0 = unlimited
    pub submit_throughput: f64,
    pub requeue_delay_secs: u64,
    pub dlr_expiry_secs: u64,
    pub dlr_msgid_base: DlrMsgIdBase,
    pub custom_tlvs: Vec<TlvRule>,
    pub log_privacy: bool,
    #[serde(default)]
    pub auto_detect_ton_npi: bool,
    /// Include optional TLV `more_messages_to_send` (`0x0426`) on multipart `submit_sm` PDUs.
    /// Defaults to `true`; set to `false` for carriers that reject `0x0426` with
    /// `ESME_ROPTPARNOTALLWD` (`jookies/jasmin#545`).
    #[serde(default = "default_true")]
    pub send_more_messages_to_send: bool,
    /// Apply connector `source_addr_ton`/`source_addr_npi`/`dest_addr_ton`/`dest_addr_npi`
    /// defaults (and `auto_detect_ton_npi`) when an SMPP Server ESME sends `(0, 0)` UNKNOWN
    /// (`jookies/jasmin#497`, `#717`). Defaults to `true`.
    #[serde(default = "default_true")]
    pub apply_ton_npi_on_unknown: bool,
    /// Optional SMPP protocol `interface_version` negotiated in upstream `bind_*` PDUs.
    /// Accepts `0x34` (`52`, SMPP v3.4) or `0x50` (`80`, SMPP v5.0). Defaults to `None` (`0x34`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_smpp_interface_version"
    )]
    pub interface_version: Option<u8>,
    pub enabled: bool,
}

impl SmppClientConfig {
    pub fn new(cid: Cid, host: impl Into<String>, port: u16) -> Self {
        Self {
            cid,
            host: host.into(),
            port,
            binds: 1,
            max_window: 256,
            tls: SmppTlsConfig::default(),
            bind_mode: BindMode::Transceiver,
            username: CompactString::new("smppclient"),
            password: CompactString::new("password"),
            system_type: CompactString::default(),
            addr_range: None,
            bind_ton: 0,
            bind_npi: 0,
            source_addr: None,
            source_addr_ton: 2, // NATIONAL
            source_addr_npi: 1, // ISDN
            dest_addr_ton: 1,   // INTERNATIONAL
            dest_addr_npi: 1,   // ISDN
            service_type: CompactString::default(),
            esm_class: 0x03, // STORE_AND_FORWARD
            protocol_id: 0,
            priority_flag: 0,
            validity_period: None,
            replace_if_present_flag: 0,
            sm_default_msg_id: 0,
            data_coding: 0,
            bind_timeout_secs: 30,
            enquire_link_interval_secs: 30,
            inactivity_timeout_secs: 300,
            response_timeout_secs: 120,
            pdu_read_timeout_secs: 10,
            reconnect_on_loss: true,
            reconnect_on_loss_delay_secs: 10,
            reconnect_on_failure: true,
            reconnect_on_failure_delay_secs: 10,
            submit_throughput: 0.0,
            requeue_delay_secs: 120,
            dlr_expiry_secs: 86_400,
            dlr_msgid_base: DlrMsgIdBase::Same,
            custom_tlvs: Vec::new(),
            log_privacy: true,
            auto_detect_ton_npi: false,
            send_more_messages_to_send: true,
            apply_ton_npi_on_unknown: true,
            interface_version: None,
            enabled: true,
        }
    }

    /// Returns the effective SMPP `interface_version` byte (`0x34` when `interface_version` is `None`).
    #[inline]
    pub fn effective_interface_version(&self) -> u8 {
        self.interface_version.unwrap_or(SMPP_INTERFACE_VERSION_3_4)
    }

    /// Returns a redacted Admin/API view of this connector config without the plaintext password.
    pub fn redacted(&self) -> RedactedSmppClientConfig {
        RedactedSmppClientConfig::from(self)
    }
}

/// Redacted public/admin API view of [`SmppClientConfig`] that replaces plaintext
/// `password` with `password_set: bool`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedSmppClientConfig {
    pub cid: Cid,
    pub host: String,
    pub port: u16,
    pub binds: u16,
    pub max_window: u16,
    pub tls: SmppTlsConfig,
    pub bind_mode: BindMode,
    pub username: CompactString,
    pub password_set: bool,
    pub system_type: CompactString,
    pub addr_range: Option<CompactString>,
    pub bind_ton: u8,
    pub bind_npi: u8,
    pub source_addr: Option<CompactString>,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub service_type: CompactString,
    pub esm_class: u8,
    pub protocol_id: u8,
    pub priority_flag: u8,
    pub validity_period: Option<CompactString>,
    pub replace_if_present_flag: u8,
    pub sm_default_msg_id: u8,
    pub data_coding: u8,
    pub bind_timeout_secs: u64,
    pub enquire_link_interval_secs: u64,
    pub inactivity_timeout_secs: u64,
    pub response_timeout_secs: u64,
    pub pdu_read_timeout_secs: u64,
    pub reconnect_on_loss: bool,
    pub reconnect_on_loss_delay_secs: u64,
    pub reconnect_on_failure: bool,
    pub reconnect_on_failure_delay_secs: u64,
    /// 0.0 = unlimited
    pub submit_throughput: f64,
    pub requeue_delay_secs: u64,
    pub dlr_expiry_secs: u64,
    pub dlr_msgid_base: DlrMsgIdBase,
    pub custom_tlvs: Vec<TlvRule>,
    pub log_privacy: bool,
    #[serde(default)]
    pub auto_detect_ton_npi: bool,
    #[serde(default = "default_true")]
    pub send_more_messages_to_send: bool,
    #[serde(default = "default_true")]
    pub apply_ton_npi_on_unknown: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_smpp_interface_version"
    )]
    pub interface_version: Option<u8>,
    pub enabled: bool,
}

impl From<&SmppClientConfig> for RedactedSmppClientConfig {
    fn from(cfg: &SmppClientConfig) -> Self {
        Self {
            cid: cfg.cid.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            binds: cfg.binds,
            max_window: cfg.max_window,
            tls: cfg.tls.clone(),
            bind_mode: cfg.bind_mode,
            username: cfg.username.clone(),
            password_set: !cfg.password.is_empty(),
            system_type: cfg.system_type.clone(),
            addr_range: cfg.addr_range.clone(),
            bind_ton: cfg.bind_ton,
            bind_npi: cfg.bind_npi,
            source_addr: cfg.source_addr.clone(),
            source_addr_ton: cfg.source_addr_ton,
            source_addr_npi: cfg.source_addr_npi,
            dest_addr_ton: cfg.dest_addr_ton,
            dest_addr_npi: cfg.dest_addr_npi,
            service_type: cfg.service_type.clone(),
            esm_class: cfg.esm_class,
            protocol_id: cfg.protocol_id,
            priority_flag: cfg.priority_flag,
            validity_period: cfg.validity_period.clone(),
            replace_if_present_flag: cfg.replace_if_present_flag,
            sm_default_msg_id: cfg.sm_default_msg_id,
            data_coding: cfg.data_coding,
            bind_timeout_secs: cfg.bind_timeout_secs,
            enquire_link_interval_secs: cfg.enquire_link_interval_secs,
            inactivity_timeout_secs: cfg.inactivity_timeout_secs,
            response_timeout_secs: cfg.response_timeout_secs,
            pdu_read_timeout_secs: cfg.pdu_read_timeout_secs,
            reconnect_on_loss: cfg.reconnect_on_loss,
            reconnect_on_loss_delay_secs: cfg.reconnect_on_loss_delay_secs,
            reconnect_on_failure: cfg.reconnect_on_failure,
            reconnect_on_failure_delay_secs: cfg.reconnect_on_failure_delay_secs,
            submit_throughput: cfg.submit_throughput,
            requeue_delay_secs: cfg.requeue_delay_secs,
            dlr_expiry_secs: cfg.dlr_expiry_secs,
            dlr_msgid_base: cfg.dlr_msgid_base,
            custom_tlvs: cfg.custom_tlvs.clone(),
            log_privacy: cfg.log_privacy,
            auto_detect_ton_npi: cfg.auto_detect_ton_npi,
            send_more_messages_to_send: cfg.send_more_messages_to_send,
            apply_ton_npi_on_unknown: cfg.apply_ton_npi_on_unknown,
            interface_version: cfg.interface_version,
            enabled: cfg.enabled,
        }
    }
}

impl From<SmppClientConfig> for RedactedSmppClientConfig {
    fn from(cfg: SmppClientConfig) -> Self {
        Self {
            cid: cfg.cid,
            host: cfg.host,
            port: cfg.port,
            binds: cfg.binds,
            max_window: cfg.max_window,
            tls: cfg.tls,
            bind_mode: cfg.bind_mode,
            username: cfg.username,
            password_set: !cfg.password.is_empty(),
            system_type: cfg.system_type,
            addr_range: cfg.addr_range,
            bind_ton: cfg.bind_ton,
            bind_npi: cfg.bind_npi,
            source_addr: cfg.source_addr,
            source_addr_ton: cfg.source_addr_ton,
            source_addr_npi: cfg.source_addr_npi,
            dest_addr_ton: cfg.dest_addr_ton,
            dest_addr_npi: cfg.dest_addr_npi,
            service_type: cfg.service_type,
            esm_class: cfg.esm_class,
            protocol_id: cfg.protocol_id,
            priority_flag: cfg.priority_flag,
            validity_period: cfg.validity_period,
            replace_if_present_flag: cfg.replace_if_present_flag,
            sm_default_msg_id: cfg.sm_default_msg_id,
            data_coding: cfg.data_coding,
            bind_timeout_secs: cfg.bind_timeout_secs,
            enquire_link_interval_secs: cfg.enquire_link_interval_secs,
            inactivity_timeout_secs: cfg.inactivity_timeout_secs,
            response_timeout_secs: cfg.response_timeout_secs,
            pdu_read_timeout_secs: cfg.pdu_read_timeout_secs,
            reconnect_on_loss: cfg.reconnect_on_loss,
            reconnect_on_loss_delay_secs: cfg.reconnect_on_loss_delay_secs,
            reconnect_on_failure: cfg.reconnect_on_failure,
            reconnect_on_failure_delay_secs: cfg.reconnect_on_failure_delay_secs,
            submit_throughput: cfg.submit_throughput,
            requeue_delay_secs: cfg.requeue_delay_secs,
            dlr_expiry_secs: cfg.dlr_expiry_secs,
            dlr_msgid_base: cfg.dlr_msgid_base,
            custom_tlvs: cfg.custom_tlvs,
            log_privacy: cfg.log_privacy,
            auto_detect_ton_npi: cfg.auto_detect_ton_npi,
            send_more_messages_to_send: cfg.send_more_messages_to_send,
            apply_ton_npi_on_unknown: cfg.apply_ton_npi_on_unknown,
            interface_version: cfg.interface_version,
            enabled: cfg.enabled,
        }
    }
}

/// Validation errors for SMPP source/destination addresses.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AddressValidationError {
    #[error("address cannot be empty")]
    Empty,
    #[error("address contains embedded NUL byte")]
    ContainsNul,
    #[error("address length {len} octets exceeds SMPP v3.4 max of {max} octets")]
    TooLong { len: usize, max: usize },
    #[error("alphanumeric sender (TON=5) contains non-GSM-7 character '{ch}' (U+{code:04X})")]
    AlphanumericNonGsm7 { ch: char, code: u32 },
    #[error(
        "alphanumeric sender (TON=5) length {septets} septets exceeds 3GPP max of {max} septets"
    )]
    AlphanumericTooLong { septets: usize, max: usize },
}

/// Returns the GSM 03.38 septet length of `s`, or `Err(ch)` on the first character
/// not representable in the 3GPP TS 23.038 7-bit default or extension alphabet.
pub fn gsm7_septet_len(s: &str) -> Result<usize, char> {
    let mut septets = 0usize;
    for ch in s.chars() {
        let step = match ch {
            // Fast path: 1:1 ASCII subset of GSM-7 basic alphabet
            ' ' | '!' | '"' | '#' | '%'..='?' | 'A'..='Z' | 'a'..='z' => 1,
            // Remaining GSM-7 basic table characters
            '@' | '\u{00A3}' | '$' | '\u{00A5}' | '\u{00E8}' | '\u{00E9}' | '\u{00F9}'
            | '\u{00EC}' | '\u{00F2}' | '\u{00C7}' | '\n' | '\u{00D8}' | '\u{00F8}' | '\r'
            | '\u{00C5}' | '\u{00E5}' | '\u{0394}' | '_' | '\u{03A6}' | '\u{0393}' | '\u{039B}'
            | '\u{03A9}' | '\u{03A0}' | '\u{03A8}' | '\u{03A3}' | '\u{0398}' | '\u{039E}'
            | '\u{00C6}' | '\u{00E6}' | '\u{00DF}' | '\u{00C9}' | '\u{00A4}' | '\u{00A1}'
            | '\u{00C4}' | '\u{00D6}' | '\u{00D1}' | '\u{00DC}' | '\u{00A7}' | '\u{00BF}'
            | '\u{00E4}' | '\u{00F6}' | '\u{00F1}' | '\u{00FC}' | '\u{00E0}' => 1,
            // GSM-7 extension table (0x1B + ext = 2 septets)
            '\x0C' | '^' | '{' | '}' | '\\' | '[' | '~' | ']' | '|' | '\u{20AC}' => 2,
            _ => return Err(ch),
        };
        septets += step;
    }
    Ok(septets)
}

/// Strips a leading `'+'` from an E.164 international digit string (e.g. `"+6281234"` -> `"6281234"`).
/// Non-numeric strings like `"+ACME"` or `"+"` are returned unchanged.
#[inline]
pub fn strip_e164_plus(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('+')
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        rest
    } else {
        addr
    }
}

/// Normalizes an address for transmission on the SMPP wire.
///
/// For `TON = 1` (International E.164), strips a leading `'+'` before ASCII digits so carriers
/// do not reject the PDU with `ESME_RINVDSTADR`/`ESME_RINVSRCADR` (`jookies/jasmin#357`).
#[inline]
pub fn normalize_wire_address(addr: &str, ton: u8) -> &str {
    if ton == 1 {
        strip_e164_plus(addr)
    } else {
        addr
    }
}

/// Auto-detects SMPP 3.4 `(ton, npi)` and normalizes the wire address in one step.
///
/// - Empty string -> `("", 0, 0)` (Unknown / Unknown).
/// - Leading `'+'` + ASCII digits -> `(digits_without_plus, 1, 1)` (International / ISDN).
/// - Pure ASCII digits: len >= 7 without leading `'0'` -> `(addr, 1, 1)`, else -> `(addr, 2, 1)`.
/// - Any other non-empty string -> `(addr, 5, 0)` (Alphanumeric / Unknown).
#[inline]
pub fn detect_and_normalize_ton_npi(addr: &str) -> (&str, u8, u8) {
    let (ton, npi) = detect_ton_npi(addr);
    (normalize_wire_address(addr, ton), ton, npi)
}

/// Resolves wire address and `(ton, npi)` given connector defaults and `auto_detect_ton_npi`.
///
/// Always maps an empty address to `("", 0, 0)` (Unknown / Unknown) rather than inheriting
/// non-zero connector defaults like `(2, 1)` National/ISDN.
#[inline]
pub fn resolve_address_ton_npi(
    addr: &str,
    default_ton: u8,
    default_npi: u8,
    auto_detect_ton_npi: bool,
) -> (&str, u8, u8) {
    if addr.is_empty() {
        return ("", 0, 0);
    }
    if auto_detect_ton_npi {
        detect_and_normalize_ton_npi(addr)
    } else {
        (
            normalize_wire_address(addr, default_ton),
            default_ton,
            default_npi,
        )
    }
}

/// Validates an SMPP `source_addr` or `destination_addr` against SMPP v3.4 and 3GPP TS 23.040
/// wire rules:
/// - Rejects empty address unless `allow_empty` is `true` (valid for `source_addr`, not `destination_addr`).
/// - Rejects embedded NUL (`\0`) bytes.
/// - Enforces SMPP v3.4 maximum of 20 octets (`MAX_SMPP_ADDR_OCTETS`).
/// - When `ton == 5` (Alphanumeric), enforces GSM-7 alphabet and 11-septet max (`MAX_ALPHANUMERIC_SENDER_SEPTETS`).
pub fn validate_smpp_address(
    addr: &str,
    ton: u8,
    allow_empty: bool,
) -> Result<(), AddressValidationError> {
    if addr.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err(AddressValidationError::Empty)
        };
    }
    if addr.as_bytes().contains(&0) {
        return Err(AddressValidationError::ContainsNul);
    }
    if addr.len() > MAX_SMPP_ADDR_OCTETS {
        return Err(AddressValidationError::TooLong {
            len: addr.len(),
            max: MAX_SMPP_ADDR_OCTETS,
        });
    }
    if ton == 5 {
        let septets =
            gsm7_septet_len(addr).map_err(|ch| AddressValidationError::AlphanumericNonGsm7 {
                ch,
                code: ch as u32,
            })?;
        if septets > MAX_ALPHANUMERIC_SENDER_SEPTETS {
            return Err(AddressValidationError::AlphanumericTooLong {
                septets,
                max: MAX_ALPHANUMERIC_SENDER_SEPTETS,
            });
        }
    }
    Ok(())
}

/// Auto-detects SMPP 3.4 `(ton, npi)` for an address string when
/// [`SmppClientConfig::auto_detect_ton_npi`] is enabled.
///
/// Rules:
/// - Empty string -> `(0, 0)` (Unknown / Unknown).
/// - Leading `'+'` followed by 1+ ASCII digits (e.g. `"+628123456789"`) -> `(1, 1)`
///   (International / ISDN).
/// - Pure ASCII digits:
///   - Length `>= 7` and not starting with `'0'` (international E.164 format, e.g.
///     `"628123456789"`, `"14155551234"`) -> `(1, 1)` (International / ISDN).
///   - Length `<= 6` (short code, e.g. `"12345"`, `"9988"`) or leading `'0'` (national
///     format, e.g. `"08123456789"`) -> `(2, 1)` (National / ISDN).
/// - Any other non-empty string (alphanumeric Sender ID like `"ACME"`, `"Bank123"`,
///   `"ACME-OTP"`) -> `(5, 0)` (Alphanumeric / Unknown).
#[inline]
pub fn detect_ton_npi(addr: &str) -> (u8, u8) {
    if addr.is_empty() {
        return (0, 0);
    }
    if let Some(rest) = addr.strip_prefix('+')
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return (1, 1);
    }
    if addr.bytes().all(|b| b.is_ascii_digit()) {
        if addr.len() >= 7 && !addr.starts_with('0') {
            return (1, 1);
        }
        return (2, 1);
    }
    (5, 0)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    #[default]
    Get,
    Post,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpConnector {
    pub cid: Cid,
    pub base_url: String,
    pub method: HttpMethod,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MoConnectorRef {
    Http(Cid),
    Smpps(CompactString),
}
