use crate::ids::Cid;
use bytes::Bytes;
use compact_str::CompactString;
use serde::{Deserialize, Serialize};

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
            enabled: true,
        }
    }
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
