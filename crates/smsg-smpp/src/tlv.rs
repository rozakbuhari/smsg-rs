use bytes::{BufMut, Bytes, BytesMut};
use smsg_core::{CustomTlv, TlvRule, TlvValueType};
use thiserror::Error;

/// Standard SMPP v3.4/v5.0 optional parameter (TLV) tag constants.
pub mod tlv_tag {
    pub const DEST_ADDR_SUBUNIT: u16 = 0x0005;
    pub const DEST_NETWORK_TYPE: u16 = 0x0006;
    pub const DEST_BEARER_TYPE: u16 = 0x0007;
    pub const DEST_TELEMATICS_ID: u16 = 0x0008;
    pub const SOURCE_ADDR_SUBUNIT: u16 = 0x000D;
    pub const SOURCE_NETWORK_TYPE: u16 = 0x000E;
    pub const SOURCE_BEARER_TYPE: u16 = 0x000F;
    pub const SOURCE_TELEMATICS_ID: u16 = 0x0010;
    pub const QOS_TIME_TO_LIVE: u16 = 0x0017;
    pub const PAYLOAD_TYPE: u16 = 0x0019;
    pub const ADDITIONAL_STATUS_INFO_TEXT: u16 = 0x001D;
    pub const RECEIPTED_MESSAGE_ID: u16 = 0x001E;
    pub const MS_MSG_WAIT_FACILITIES: u16 = 0x0030;
    pub const PRIVACY_INDICATOR: u16 = 0x0201;
    pub const SOURCE_SUBADDRESS: u16 = 0x0202;
    pub const DEST_SUBADDRESS: u16 = 0x0203;
    pub const USER_MESSAGE_REFERENCE: u16 = 0x0204;
    pub const USER_RESPONSE_CODE: u16 = 0x0205;
    pub const SOURCE_PORT: u16 = 0x020A;
    pub const DESTINATION_PORT: u16 = 0x020B;
    pub const SAR_MSG_REF_NUM: u16 = 0x020C;
    pub const LANGUAGE_INDICATOR: u16 = 0x020D;
    pub const SAR_TOTAL_SEGMENTS: u16 = 0x020E;
    pub const SAR_SEGMENT_SEQNUM: u16 = 0x020F;
    pub const SC_INTERFACE_VERSION: u16 = 0x0210;
    pub const CALLBACK_NUM_PRES_IND: u16 = 0x0302;
    pub const CALLBACK_NUM_ATAG: u16 = 0x0303;
    pub const NUMBER_OF_MESSAGES: u16 = 0x0304;
    pub const CALLBACK_NUM: u16 = 0x0381;
    pub const DPF_RESULT: u16 = 0x0420;
    pub const SET_DPF: u16 = 0x0421;
    pub const MS_AVAILABILITY_STATUS: u16 = 0x0422;
    pub const NETWORK_ERROR_CODE: u16 = 0x0423;
    pub const MESSAGE_PAYLOAD: u16 = 0x0424;
    pub const DELIVERY_FAILURE_REASON: u16 = 0x0425;
    pub const MORE_MESSAGES_TO_SEND: u16 = 0x0426;
    pub const MESSAGE_STATE: u16 = 0x0427;
    pub const CONGESTION_STATE: u16 = 0x0428;
    pub const USSD_SERVICE_OP: u16 = 0x0501;
    pub const BROADCAST_CHANNEL_INDICATOR: u16 = 0x0600;
    pub const BROADCAST_CONTENT_TYPE: u16 = 0x0601;
    pub const BROADCAST_CONTENT_TYPE_INFO: u16 = 0x0602;
    pub const BROADCAST_MESSAGE_CLASS: u16 = 0x0603;
    pub const BROADCAST_REP_NUM: u16 = 0x0604;
    pub const BROADCAST_FREQUENCY_INTERVAL: u16 = 0x0605;
    pub const BROADCAST_AREA_IDENTIFIER: u16 = 0x0606;
    pub const BROADCAST_ERROR_STATUS: u16 = 0x0607;
    pub const BROADCAST_AREA_SUCCESS: u16 = 0x0608;
    pub const BROADCAST_END_TIME: u16 = 0x0609;
    pub const BROADCAST_SERVICE_GROUP: u16 = 0x060A;
    pub const BILLING_IDENTIFICATION: u16 = 0x060B;
    pub const SOURCE_NETWORK_ID: u16 = 0x060D;
    pub const DEST_NETWORK_ID: u16 = 0x060E;
    pub const SOURCE_NODE_ID: u16 = 0x060F;
    pub const DEST_NODE_ID: u16 = 0x0610;
    pub const DEST_ADDR_NP_RESOLUTION: u16 = 0x0611;
    pub const DEST_ADDR_NP_INFORMATION: u16 = 0x0612;
    pub const DEST_ADDR_NP_COUNTRY: u16 = 0x0613;
    pub const DISPLAY_TIME: u16 = 0x1201;
    pub const SMS_SIGNAL: u16 = 0x1203;
    pub const MS_VALIDITY: u16 = 0x1204;
    pub const ALERT_ON_MESSAGE_DELIVERY: u16 = 0x130C;
    pub const ITS_REPLY_TYPE: u16 = 0x1380;
    pub const ITS_SESSION_INFO: u16 = 0x1383;
    pub const VENDOR_SPECIFIC_START: u16 = 0x1400;
    pub const VENDOR_SPECIFIC_END: u16 = 0x3FFF;

    /// Returns `true` if `tag` falls within the SMPP vendor-specific TLV range (`0x1400..=0x3FFF`).
    #[inline]
    pub const fn is_vendor_specific(tag: u16) -> bool {
        tag >= VENDOR_SPECIFIC_START && tag <= VENDOR_SPECIFIC_END
    }
}

pub use tlv_tag::is_vendor_specific;

/// Raw SMPP Tag-Length-Value optional parameter.
///
/// Unknown tags and unknown subaddress type tags (e.g. `0x0202`, `0x0203`)
/// are preserved losslessly as raw `Bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tlv {
    pub tag: u16,
    pub value: Bytes,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TlvError {
    #[error("missing required TLV tag 0x{tag:04x}")]
    MissingRequired { tag: u16 },
    #[error("TLV tag 0x{tag:04x} invalid length {actual} for type {expected_type:?}")]
    InvalidLength {
        tag: u16,
        expected_type: TlvValueType,
        actual: usize,
    },
    #[error("TLV tag 0x{tag:04x} exceeds max length {max} (actual {actual})")]
    ExceedsMaxLength { tag: u16, max: usize, actual: usize },
    #[error("TLV tag 0x{tag:04x} COctetString missing trailing NUL terminator")]
    MissingNulTerminator { tag: u16 },
    #[error("TLV tag 0x{tag:04x} value exceeds u16 wire length limit ({actual})")]
    WireLengthOverflow { tag: u16, actual: usize },
}

impl Tlv {
    pub fn new(tag: u16, value: impl Into<Bytes>) -> Self {
        Self {
            tag,
            value: value.into(),
        }
    }

    pub fn u8(tag: u16, v: u8) -> Self {
        Self {
            tag,
            value: Bytes::copy_from_slice(&[v]),
        }
    }

    pub fn u16(tag: u16, v: u16) -> Self {
        Self {
            tag,
            value: Bytes::copy_from_slice(&v.to_be_bytes()),
        }
    }

    pub fn u32(tag: u16, v: u32) -> Self {
        Self {
            tag,
            value: Bytes::copy_from_slice(&v.to_be_bytes()),
        }
    }

    pub fn u64(tag: u16, v: u64) -> Self {
        Self {
            tag,
            value: Bytes::copy_from_slice(&v.to_be_bytes()),
        }
    }

    pub fn octet_string(tag: u16, v: impl Into<Bytes>) -> Self {
        Self::new(tag, v)
    }

    /// Encodes a C-Octet string (NUL-terminated). If `s` already ends with `\0`, it is not duplicated.
    pub fn c_octet_string(tag: u16, s: impl AsRef<[u8]>) -> Self {
        let bytes = s.as_ref();
        if bytes.last() == Some(&0) {
            Self::new(tag, Bytes::copy_from_slice(bytes))
        } else {
            let mut buf = BytesMut::with_capacity(bytes.len() + 1);
            buf.put_slice(bytes);
            buf.put_u8(0);
            Self::new(tag, buf.freeze())
        }
    }

    pub fn as_u8(&self) -> Option<u8> {
        (self.value.len() == 1).then(|| self.value[0])
    }

    pub fn as_u16(&self) -> Option<u16> {
        let arr: [u8; 2] = self.value.as_ref().try_into().ok()?;
        Some(u16::from_be_bytes(arr))
    }

    pub fn as_u32(&self) -> Option<u32> {
        let arr: [u8; 4] = self.value.as_ref().try_into().ok()?;
        Some(u32::from_be_bytes(arr))
    }

    pub fn as_u64(&self) -> Option<u64> {
        let arr: [u8; 8] = self.value.as_ref().try_into().ok()?;
        Some(u64::from_be_bytes(arr))
    }

    /// Interprets the TLV value as a C-Octet string (stripping trailing NUL byte(s)) as UTF-8 lossy.
    pub fn as_c_str_lossy(&self) -> String {
        let slice = self.value.as_ref();
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).into_owned()
    }

    pub fn wire_len(&self) -> usize {
        4 + self.value.len()
    }

    /// Encodes a [`CustomTlv`] into a wire [`Tlv`], ensuring COctetString NUL termination and type length constraints.
    pub fn from_custom(custom: &CustomTlv) -> Result<Self, TlvError> {
        let value = match custom.value_type {
            TlvValueType::Int1 => {
                if custom.value.len() != 1 {
                    return Err(TlvError::InvalidLength {
                        tag: custom.tag,
                        expected_type: custom.value_type,
                        actual: custom.value.len(),
                    });
                }
                custom.value.clone()
            }
            TlvValueType::Int2 => {
                if custom.value.len() != 2 {
                    return Err(TlvError::InvalidLength {
                        tag: custom.tag,
                        expected_type: custom.value_type,
                        actual: custom.value.len(),
                    });
                }
                custom.value.clone()
            }
            TlvValueType::Int4 => {
                if custom.value.len() != 4 {
                    return Err(TlvError::InvalidLength {
                        tag: custom.tag,
                        expected_type: custom.value_type,
                        actual: custom.value.len(),
                    });
                }
                custom.value.clone()
            }
            TlvValueType::Int8 => {
                if custom.value.len() != 8 {
                    return Err(TlvError::InvalidLength {
                        tag: custom.tag,
                        expected_type: custom.value_type,
                        actual: custom.value.len(),
                    });
                }
                custom.value.clone()
            }
            TlvValueType::OctetString => custom.value.clone(),
            TlvValueType::COctetString => {
                if custom.value.last() == Some(&0) {
                    custom.value.clone()
                } else {
                    let mut buf = BytesMut::with_capacity(custom.value.len() + 1);
                    buf.put_slice(&custom.value);
                    buf.put_u8(0);
                    buf.freeze()
                }
            }
        };

        if value.len() > u16::MAX as usize {
            return Err(TlvError::WireLengthOverflow {
                tag: custom.tag,
                actual: value.len(),
            });
        }

        Ok(Self {
            tag: custom.tag,
            value,
        })
    }

    /// Validates this TLV against a single [`TlvRule`].
    pub fn validate_against(&self, rule: &TlvRule) -> Result<(), TlvError> {
        let len = self.value.len();
        if len > u16::MAX as usize {
            return Err(TlvError::WireLengthOverflow {
                tag: self.tag,
                actual: len,
            });
        }
        if let Some(max) = rule.max_length
            && len > max
        {
            return Err(TlvError::ExceedsMaxLength {
                tag: self.tag,
                max,
                actual: len,
            });
        }
        match rule.value_type {
            TlvValueType::Int1 if len != 1 => Err(TlvError::InvalidLength {
                tag: self.tag,
                expected_type: rule.value_type,
                actual: len,
            }),
            TlvValueType::Int2 if len != 2 => Err(TlvError::InvalidLength {
                tag: self.tag,
                expected_type: rule.value_type,
                actual: len,
            }),
            TlvValueType::Int4 if len != 4 => Err(TlvError::InvalidLength {
                tag: self.tag,
                expected_type: rule.value_type,
                actual: len,
            }),
            TlvValueType::Int8 if len != 8 => Err(TlvError::InvalidLength {
                tag: self.tag,
                expected_type: rule.value_type,
                actual: len,
            }),
            TlvValueType::COctetString if self.value.last() != Some(&0) => {
                Err(TlvError::MissingNulTerminator { tag: self.tag })
            }
            _ => Ok(()),
        }
    }
}

/// Validates a slice of TLVs against a set of [`TlvRule`]s.
pub fn validate_tlvs(tlvs: &[Tlv], rules: &[TlvRule]) -> Result<(), TlvError> {
    for rule in rules {
        let mut found = false;
        for tlv in tlvs.iter().filter(|t| t.tag == rule.tag) {
            found = true;
            tlv.validate_against(rule)?;
        }
        if rule.required && !found {
            return Err(TlvError::MissingRequired { tag: rule.tag });
        }
    }
    Ok(())
}

/// Variable-length `network_error_code` (`0x0423`) carrier view.
///
/// Standard SMPP v3.4 specifies 3 bytes (`network_type: u8`, `error_code: u16`),
/// but real-world carriers occasionally send 1, 2, 4, or arbitrary bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkErrorCode {
    pub raw: Bytes,
}

impl NetworkErrorCode {
    pub fn from_tlv(tlv: &Tlv) -> Option<Self> {
        (tlv.tag == tlv_tag::NETWORK_ERROR_CODE).then(|| Self {
            raw: tlv.value.clone(),
        })
    }

    pub fn network_type(&self) -> Option<u8> {
        self.raw.first().copied()
    }

    /// Returns the 16-bit error code if at least 3 bytes are present.
    pub fn error_code_u16(&self) -> Option<u16> {
        if self.raw.len() >= 3 {
            Some(u16::from_be_bytes([self.raw[1], self.raw[2]]))
        } else {
            None
        }
    }
}

pub fn find_tlv(tlvs: &[Tlv], tag: u16) -> Option<&Tlv> {
    tlvs.iter().find(|t| t.tag == tag)
}

/// Typed representation of the SMPP `ussd_service_op` (`0x0501`) optional parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UssdServiceOp {
    /// PSSD indication (`0x00`).
    PssdInd,
    /// PSSR indication (`0x01`).
    PssrInd,
    /// USSR request (`0x02`).
    UssrReq,
    /// USSN request (`0x03`).
    UssnReq,
    /// PSSD response (`0x10`).
    PssdResp,
    /// PSSR response (`0x11`).
    PssrResp,
    /// USSR confirm (`0x12`).
    UssrConf,
    /// USSN confirm (`0x13`).
    UssnConf,
    /// Any other carrier-specific or reserved USSD service operation code.
    Other(u8),
}

impl UssdServiceOp {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::PssdInd,
            0x01 => Self::PssrInd,
            0x02 => Self::UssrReq,
            0x03 => Self::UssnReq,
            0x10 => Self::PssdResp,
            0x11 => Self::PssrResp,
            0x12 => Self::UssrConf,
            0x13 => Self::UssnConf,
            other => Self::Other(other),
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::PssdInd => 0x00,
            Self::PssrInd => 0x01,
            Self::UssrReq => 0x02,
            Self::UssnReq => 0x03,
            Self::PssdResp => 0x10,
            Self::PssrResp => 0x11,
            Self::UssrConf => 0x12,
            Self::UssnConf => 0x13,
            Self::Other(v) => v,
        }
    }

    pub fn from_tlv(tlv: &Tlv) -> Option<Self> {
        (tlv.tag == tlv_tag::USSD_SERVICE_OP)
            .then(|| tlv.as_u8())
            .flatten()
            .map(Self::from_u8)
    }

    pub fn to_tlv(self) -> Tlv {
        Tlv::u8(tlv_tag::USSD_SERVICE_OP, self.as_u8())
    }
}

impl From<u8> for UssdServiceOp {
    #[inline]
    fn from(v: u8) -> Self {
        Self::from_u8(v)
    }
}

impl From<UssdServiceOp> for u8 {
    #[inline]
    fn from(op: UssdServiceOp) -> Self {
        op.as_u8()
    }
}

/// Typed representation of the SMPP v5.0 `congestion_state` (`0x0428`) optional parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CongestionState {
    pub value: u8,
}

impl CongestionState {
    #[inline]
    pub const fn new(value: u8) -> Self {
        Self { value }
    }

    pub fn from_tlv(tlv: &Tlv) -> Option<Self> {
        (tlv.tag == tlv_tag::CONGESTION_STATE)
            .then(|| tlv.as_u8())
            .flatten()
            .map(Self::new)
    }

    pub fn to_tlv(self) -> Tlv {
        Tlv::u8(tlv_tag::CONGESTION_STATE, self.value)
    }

    /// Returns `true` when the peer reports congestion (`value >= 80`).
    #[inline]
    pub const fn is_congested(self) -> bool {
        self.value >= 80
    }

    /// Returns `true` when load is in the non-idle, non-congested operating band (`1..=79`).
    #[inline]
    pub const fn is_optimum(self) -> bool {
        self.value >= 1 && self.value <= 79
    }

    /// Returns `true` when the peer reports idle (`value == 0`).
    #[inline]
    pub const fn is_idle(self) -> bool {
        self.value == 0
    }
}

/// Typed representation of the SMPP v5.0 `billing_identification` (`0x060B`) optional parameter.
///
/// Wire format is a 1-byte `format_code` followed by format-specific raw bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BillingIdentification {
    pub format_code: u8,
    pub data: Bytes,
}

impl BillingIdentification {
    pub fn new(format_code: u8, data: impl Into<Bytes>) -> Self {
        Self {
            format_code,
            data: data.into(),
        }
    }

    pub fn from_tlv(tlv: &Tlv) -> Option<Self> {
        if tlv.tag != tlv_tag::BILLING_IDENTIFICATION || tlv.value.is_empty() {
            return None;
        }
        Some(Self {
            format_code: tlv.value[0],
            data: tlv.value.slice(1..),
        })
    }

    pub fn to_tlv(&self) -> Tlv {
        let mut buf = BytesMut::with_capacity(1 + self.data.len());
        buf.put_u8(self.format_code);
        buf.put_slice(&self.data);
        Tlv::new(tlv_tag::BILLING_IDENTIFICATION, buf.freeze())
    }
}

/// Standard 16-bit WDP port-addressing UDH builder for WAP Push (SI/SL) and port-addressed binary SMS.
///
/// Default WAP Push UDH bytes: `[0x06, 0x05, 0x04, 0x0B, 0x84, 0x23, 0xF0]`
/// (`dest_port = 2948`, `src_port = 9200`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WapPushUdh {
    pub dest_port: u16,
    pub src_port: u16,
}

impl WapPushUdh {
    pub const DEFAULT_DEST_PORT: u16 = 2948;
    pub const DEFAULT_SRC_PORT: u16 = 9200;
    pub const STANDARD_BYTES: [u8; 7] = [0x06, 0x05, 0x04, 0x0B, 0x84, 0x23, 0xF0];

    #[inline]
    pub const fn standard() -> Self {
        Self {
            dest_port: Self::DEFAULT_DEST_PORT,
            src_port: Self::DEFAULT_SRC_PORT,
        }
    }

    #[inline]
    pub const fn new(dest_port: u16, src_port: u16) -> Self {
        Self {
            dest_port,
            src_port,
        }
    }

    #[inline]
    pub const fn to_bytes(self) -> [u8; 7] {
        let [dh, dl] = self.dest_port.to_be_bytes();
        let [sh, sl] = self.src_port.to_be_bytes();
        [0x06, 0x05, 0x04, dh, dl, sh, sl]
    }

    /// Prefixes this 7-byte WDP UDH in front of the given WSP/WBXML payload bytes.
    pub fn build_payload(self, wbxml_body: &[u8]) -> Bytes {
        let udh = self.to_bytes();
        let mut buf = BytesMut::with_capacity(udh.len() + wbxml_body.len());
        buf.put_slice(&udh);
        buf.put_slice(wbxml_body);
        buf.freeze()
    }
}

impl Default for WapPushUdh {
    #[inline]
    fn default() -> Self {
        Self::standard()
    }
}
