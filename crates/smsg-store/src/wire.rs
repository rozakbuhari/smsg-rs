//! Versioned, evolvable `prost` wire framing for durable `fjall` records and NATS JetStream payloads.
//!
//! Every binary record carries a 5-byte prefix (`4-byte ASCII magic + 1-byte schema version`)
//! followed by a Protobuf (`prost`) payload with explicit field tags so older readers safely
//! skip unknown fields and newer readers default missing fields during mixed-version rolling upgrades.

use crate::error::{StoreError, StoreResult};
use crate::traits::{
    ChargeToken, DlqEntry, DlrCdrMeta, DlrOrigin, DlrReceiptRecord, DlrRegistration,
    IngressEnvelope, MtPart,
};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use prost::Message;
use smallvec::SmallVec;
use smsg_core::{Cid, CustomTlv, DlrLevel, HttpMethod, Money, TlvValueType, Uid};
use uuid::Uuid;

/// NATS JetStream schema version header attached to all cluster queue/routing messages.
pub const SCHEMA_VERSION_HEADER: &str = "X-Smsg-Schema-Version";
/// Current schema version header value for NATS JetStream payloads.
pub const SCHEMA_VERSION_V1: &str = "1";

/// 4-byte magic prefix for standalone fjall WAL records (`SMGW\x01`).
pub const MAGIC_WAL: &[u8; 4] = b"SMGW";
pub const WIRE_VERSION_WAL: u8 = 1;

/// 4-byte magic prefix for standalone fjall DLQ records (`SMDL\x01`).
pub const MAGIC_DLQ: &[u8; 4] = b"SMDL";
pub const WIRE_VERSION_DLQ: u8 = 1;

/// 4-byte magic prefix for standalone fjall & cluster KV DLR correlation records (`SMDR\x01`).
pub const MAGIC_DLR: &[u8; 4] = b"SMDR";
pub const WIRE_VERSION_DLR: u8 = 1;

/// 4-byte magic prefix for cluster KV pending DLR origin records (`SMPO\x01`).
pub const MAGIC_DLR_PENDING: &[u8; 4] = b"SMPO";
pub const WIRE_VERSION_DLR_PENDING: u8 = 1;

/// 4-byte magic prefix for cluster JetStream single-part MT/DLQ payloads (`SMMT\x01`).
pub const MAGIC_CLUSTER_MT: &[u8; 4] = b"SMMT";
pub const WIRE_VERSION_CLUSTER_MT: u8 = 1;

/// 4-byte magic prefix for cluster JetStream atomic multipart MT envelopes (`SMMP\x01`).
pub const MAGIC_CLUSTER_MULTIPART: &[u8; 4] = b"SMMP";
pub const WIRE_VERSION_CLUSTER_MULTIPART: u8 = 1;

/// 4-byte magic prefix for cross-node ESME delivery PDUs (`SMDP\x02`).
pub const MAGIC_ESME_PDU: &[u8; 4] = b"SMDP";
pub const WIRE_VERSION_ESME_PDU: u8 = 2;

/// 4-byte magic prefix for cluster KV multipart MO reassembly state (`SMMO\x01`).
pub const MAGIC_MO_REASSEMBLY: &[u8; 4] = b"SMMO";
pub const WIRE_VERSION_MO_REASSEMBLY: u8 = 1;

/// Encodes a `prost::Message` with a 4-byte ASCII magic + 1-byte schema version prefix.
pub fn encode_framed<M: Message>(magic: &[u8; 4], version: u8, msg: &M) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + msg.encoded_len());
    out.extend_from_slice(magic);
    out.push(version);
    msg.encode(&mut out)
        .expect("encoding prost message into Vec<u8> is infallible");
    out
}

/// Validates a 5-byte `magic + version` frame header and decodes the trailing `prost::Message`.
pub fn decode_framed<M: Message + Default>(
    magic: &[u8; 4],
    supported_version: u8,
    bytes: &[u8],
) -> StoreResult<M> {
    let magic_label = std::str::from_utf8(magic).unwrap_or("????");
    if bytes.len() < 5 {
        return Err(StoreError::Codec(format!(
            "{magic_label} wire record too short ({} bytes, need at least 5)",
            bytes.len()
        )));
    }
    if &bytes[..4] != magic {
        return Err(StoreError::Codec(format!(
            "{magic_label} wire magic mismatch: expected {magic:?}, got {:?} \
             (if upgrading from v0.5.x, drain queues and clear legacy fjall WAL/DLR directories \
             or JetStream streams before starting v0.6.0; see CHANGELOG.md)",
            &bytes[..4]
        )));
    }
    let version = bytes[4];
    if version != supported_version {
        return Err(StoreError::UnsupportedSchemaVersion(format!(
            "unsupported {magic_label} wire schema version {version} (supported: {supported_version})"
        )));
    }
    M::decode(&bytes[5..])
        .map_err(|e| StoreError::Codec(format!("{magic_label} prost decode: {e}")))
}

/// Validates an optional `X-Smsg-Schema-Version` NATS JetStream header when present.
pub fn check_schema_version_header(
    headers: Option<&async_nats::HeaderMap>,
    supported: &str,
) -> StoreResult<()> {
    if let Some(raw) = headers.and_then(|h| h.get(SCHEMA_VERSION_HEADER)) {
        let val = raw.as_str();
        if val != supported {
            return Err(StoreError::UnsupportedSchemaVersion(format!(
                "unsupported {SCHEMA_VERSION_HEADER} '{val}' (supported: '{supported}')"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Primitive helpers
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct WireTimestamp {
    #[prost(int64, tag = "1")]
    pub secs: i64,
    #[prost(uint32, tag = "2")]
    pub nanos: u32,
}

impl From<DateTime<Utc>> for WireTimestamp {
    fn from(dt: DateTime<Utc>) -> Self {
        Self {
            secs: dt.timestamp(),
            nanos: dt.timestamp_subsec_nanos(),
        }
    }
}

impl TryFrom<WireTimestamp> for DateTime<Utc> {
    type Error = StoreError;

    fn try_from(ts: WireTimestamp) -> StoreResult<Self> {
        DateTime::<Utc>::from_timestamp(ts.secs, ts.nanos).ok_or_else(|| {
            StoreError::Codec(format!(
                "invalid wire timestamp secs={} nanos={}",
                ts.secs, ts.nanos
            ))
        })
    }
}

fn uuid_to_bytes(id: Uuid) -> Vec<u8> {
    id.as_bytes().to_vec()
}

fn bytes_to_uuid(raw: &[u8], field: &str) -> StoreResult<Uuid> {
    let arr: [u8; 16] = raw.try_into().map_err(|_| {
        StoreError::Codec(format!(
            "invalid UUID length for {field}: expected 16 bytes, got {}",
            raw.len()
        ))
    })?;
    Ok(Uuid::from_bytes(arr))
}

fn encode_u8_checked(v: u32, field: &str) -> StoreResult<u8> {
    u8::try_from(v)
        .map_err(|_| StoreError::Codec(format!("wire field {field} out of u8 range: {v}")))
}

fn encode_u16_checked(v: u32, field: &str) -> StoreResult<u16> {
    u16::try_from(v)
        .map_err(|_| StoreError::Codec(format!("wire field {field} out of u16 range: {v}")))
}

fn tlv_value_type_to_u32(t: TlvValueType) -> u32 {
    match t {
        TlvValueType::Int1 => 0,
        TlvValueType::Int2 => 1,
        TlvValueType::Int4 => 2,
        TlvValueType::Int8 => 3,
        TlvValueType::OctetString => 4,
        TlvValueType::COctetString => 5,
    }
}

fn u32_to_tlv_value_type(v: u32) -> StoreResult<TlvValueType> {
    match v {
        0 => Ok(TlvValueType::Int1),
        1 => Ok(TlvValueType::Int2),
        2 => Ok(TlvValueType::Int4),
        3 => Ok(TlvValueType::Int8),
        4 => Ok(TlvValueType::OctetString),
        5 => Ok(TlvValueType::COctetString),
        other => Err(StoreError::Codec(format!(
            "unknown wire TlvValueType discriminant {other}"
        ))),
    }
}

fn http_method_to_u32(m: HttpMethod) -> u32 {
    match m {
        HttpMethod::Get => 0,
        HttpMethod::Post => 1,
    }
}

fn u32_to_http_method(v: u32) -> StoreResult<HttpMethod> {
    match v {
        0 => Ok(HttpMethod::Get),
        1 => Ok(HttpMethod::Post),
        other => Err(StoreError::Codec(format!(
            "unknown wire HttpMethod discriminant {other}"
        ))),
    }
}

fn dlr_level_to_u32(l: DlrLevel) -> u32 {
    l as u8 as u32
}

fn u32_to_dlr_level(v: u32) -> StoreResult<DlrLevel> {
    u8::try_from(v)
        .ok()
        .and_then(DlrLevel::from_u8)
        .ok_or_else(|| StoreError::Codec(format!("unknown wire DlrLevel discriminant {v}")))
}

// ---------------------------------------------------------------------------
// Shared domain wire structures
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct WireCustomTlv {
    #[prost(uint32, tag = "1")]
    pub tag: u32,
    #[prost(uint32, tag = "2")]
    pub value_type: u32,
    #[prost(bytes = "bytes", tag = "3")]
    pub value: Bytes,
}

impl From<&CustomTlv> for WireCustomTlv {
    fn from(tlv: &CustomTlv) -> Self {
        Self {
            tag: u32::from(tlv.tag),
            value_type: tlv_value_type_to_u32(tlv.value_type),
            value: tlv.value.clone(),
        }
    }
}

impl TryFrom<WireCustomTlv> for CustomTlv {
    type Error = StoreError;

    fn try_from(w: WireCustomTlv) -> StoreResult<Self> {
        Ok(Self {
            tag: encode_u16_checked(w.tag, "custom_tlv.tag")?,
            value_type: u32_to_tlv_value_type(w.value_type)?,
            value: w.value,
        })
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireChargeToken {
    #[prost(string, tag = "1")]
    pub uid: String,
    #[prost(bytes = "vec", tag = "2")]
    pub lease_id: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub lease_seq: u32,
    #[prost(sint64, tag = "4")]
    pub early_micros: i64,
    #[prost(sint64, tag = "5")]
    pub late_micros: i64,
    #[prost(uint32, tag = "6")]
    pub parts: u32,
}

impl From<&ChargeToken> for WireChargeToken {
    fn from(c: &ChargeToken) -> Self {
        Self {
            uid: c.uid.as_str().to_owned(),
            lease_id: uuid_to_bytes(c.lease_id),
            lease_seq: c.lease_seq,
            early_micros: c.early.micros(),
            late_micros: c.late.micros(),
            parts: u32::from(c.parts),
        }
    }
}

impl TryFrom<WireChargeToken> for ChargeToken {
    type Error = StoreError;

    fn try_from(w: WireChargeToken) -> StoreResult<Self> {
        Ok(Self {
            uid: Uid::new_unchecked(w.uid),
            lease_id: bytes_to_uuid(&w.lease_id, "charge.lease_id")?,
            lease_seq: w.lease_seq,
            early: Money::from_micros(w.early_micros),
            late: Money::from_micros(w.late_micros),
            parts: encode_u8_checked(w.parts, "charge.parts")?,
        })
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireDlrOriginHttp {
    #[prost(string, tag = "1")]
    pub url: String,
    #[prost(uint32, tag = "2")]
    pub method: u32,
    #[prost(uint32, tag = "3")]
    pub level: u32,
    #[prost(string, tag = "4")]
    pub connector: String,
    #[prost(string, optional, tag = "5")]
    pub traceparent: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct WireDlrOriginSmpps {
    #[prost(string, tag = "1")]
    pub system_id: String,
    #[prost(string, tag = "2")]
    pub source_addr: String,
    #[prost(string, tag = "3")]
    pub destination_addr: String,
    #[prost(uint32, tag = "4")]
    pub source_addr_ton: u32,
    #[prost(uint32, tag = "5")]
    pub source_addr_npi: u32,
    #[prost(uint32, tag = "6")]
    pub dest_addr_ton: u32,
    #[prost(uint32, tag = "7")]
    pub dest_addr_npi: u32,
    #[prost(uint32, tag = "8")]
    pub registered_delivery: u32,
    #[prost(message, optional, tag = "9")]
    pub sub_date: Option<WireTimestamp>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum WireDlrOriginKind {
    #[prost(message, tag = "1")]
    Http(WireDlrOriginHttp),
    #[prost(message, tag = "2")]
    Smpps(WireDlrOriginSmpps),
}

#[derive(Clone, PartialEq, Message)]
pub struct WireDlrOrigin {
    #[prost(oneof = "WireDlrOriginKind", tags = "1, 2")]
    pub kind: Option<WireDlrOriginKind>,
}

impl From<&DlrOrigin> for WireDlrOrigin {
    fn from(o: &DlrOrigin) -> Self {
        let kind = match o {
            DlrOrigin::Http {
                url,
                method,
                level,
                connector,
                traceparent,
            } => WireDlrOriginKind::Http(WireDlrOriginHttp {
                url: url.clone(),
                method: http_method_to_u32(*method),
                level: dlr_level_to_u32(*level),
                connector: connector.as_str().to_owned(),
                traceparent: traceparent.clone(),
            }),
            DlrOrigin::Smpps {
                system_id,
                source_addr,
                destination_addr,
                source_addr_ton,
                source_addr_npi,
                dest_addr_ton,
                dest_addr_npi,
                registered_delivery,
                sub_date,
            } => WireDlrOriginKind::Smpps(WireDlrOriginSmpps {
                system_id: system_id.to_string(),
                source_addr: source_addr.to_string(),
                destination_addr: destination_addr.to_string(),
                source_addr_ton: u32::from(*source_addr_ton),
                source_addr_npi: u32::from(*source_addr_npi),
                dest_addr_ton: u32::from(*dest_addr_ton),
                dest_addr_npi: u32::from(*dest_addr_npi),
                registered_delivery: u32::from(*registered_delivery),
                sub_date: Some(WireTimestamp::from(*sub_date)),
            }),
        };
        Self { kind: Some(kind) }
    }
}

impl TryFrom<WireDlrOrigin> for DlrOrigin {
    type Error = StoreError;

    fn try_from(w: WireDlrOrigin) -> StoreResult<Self> {
        match w.kind {
            Some(WireDlrOriginKind::Http(h)) => Ok(Self::Http {
                url: h.url,
                method: u32_to_http_method(h.method)?,
                level: u32_to_dlr_level(h.level)?,
                connector: Cid::new_unchecked(h.connector),
                traceparent: h.traceparent,
            }),
            Some(WireDlrOriginKind::Smpps(s)) => Ok(Self::Smpps {
                system_id: CompactString::from(s.system_id),
                source_addr: CompactString::from(s.source_addr),
                destination_addr: CompactString::from(s.destination_addr),
                source_addr_ton: encode_u8_checked(
                    s.source_addr_ton,
                    "dlr_origin.source_addr_ton",
                )?,
                source_addr_npi: encode_u8_checked(
                    s.source_addr_npi,
                    "dlr_origin.source_addr_npi",
                )?,
                dest_addr_ton: encode_u8_checked(s.dest_addr_ton, "dlr_origin.dest_addr_ton")?,
                dest_addr_npi: encode_u8_checked(s.dest_addr_npi, "dlr_origin.dest_addr_npi")?,
                registered_delivery: encode_u8_checked(
                    s.registered_delivery,
                    "dlr_origin.registered_delivery",
                )?,
                sub_date: s
                    .sub_date
                    .ok_or_else(|| StoreError::Codec("missing dlr_origin.sub_date".into()))?
                    .try_into()?,
            }),
            None => Err(StoreError::Codec("missing WireDlrOrigin kind".into())),
        }
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireMtPart {
    #[prost(bytes = "vec", tag = "1")]
    pub parent_msg_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub part_no: u32,
    #[prost(uint32, tag = "3")]
    pub total_parts: u32,
    #[prost(string, tag = "4")]
    pub cid: String,
    #[prost(uint32, tag = "5")]
    pub priority: u32,
    #[prost(string, tag = "6")]
    pub source_addr: String,
    #[prost(string, tag = "7")]
    pub destination_addr: String,
    #[prost(bytes = "bytes", tag = "8")]
    pub short_message: Bytes,
    #[prost(uint32, tag = "9")]
    pub data_coding: u32,
    #[prost(uint32, tag = "10")]
    pub esm_class: u32,
    #[prost(uint32, tag = "11")]
    pub registered_delivery: u32,
    #[prost(string, optional, tag = "12")]
    pub validity_period: Option<String>,
    #[prost(string, optional, tag = "13")]
    pub schedule_delivery_time: Option<String>,
    #[prost(uint32, tag = "14")]
    pub protocol_id: u32,
    #[prost(uint32, tag = "15")]
    pub replace_if_present_flag: u32,
    #[prost(uint32, tag = "16")]
    pub sm_default_msg_id: u32,
    #[prost(string, tag = "17")]
    pub service_type: String,
    #[prost(uint32, tag = "18")]
    pub source_addr_ton: u32,
    #[prost(uint32, tag = "19")]
    pub source_addr_npi: u32,
    #[prost(uint32, tag = "20")]
    pub dest_addr_ton: u32,
    #[prost(uint32, tag = "21")]
    pub dest_addr_npi: u32,
    #[prost(message, repeated, tag = "22")]
    pub custom_tlvs: Vec<WireCustomTlv>,
    #[prost(uint32, optional, tag = "23")]
    pub sar_ref: Option<u32>,
    #[prost(message, optional, tag = "24")]
    pub created_at: Option<WireTimestamp>,
    #[prost(message, optional, tag = "25")]
    pub expires_at: Option<WireTimestamp>,
    #[prost(string, optional, tag = "26")]
    pub traceparent: Option<String>,
    #[prost(string, optional, tag = "27")]
    pub client_ref: Option<String>,
    #[prost(string, optional, tag = "28")]
    pub uid: Option<String>,
    #[prost(string, optional, tag = "29")]
    pub gid: Option<String>,
    #[prost(string, optional, tag = "30")]
    pub source_connector: Option<String>,
    #[prost(sint64, tag = "31")]
    pub unit_rate_micros: i64,
    #[prost(sint64, tag = "32")]
    pub total_charge_micros: i64,
    #[prost(string, repeated, tag = "33")]
    pub tags: Vec<String>,
}

impl From<&MtPart> for WireMtPart {
    fn from(p: &MtPart) -> Self {
        Self {
            parent_msg_id: uuid_to_bytes(p.parent_msg_id),
            part_no: u32::from(p.part_no),
            total_parts: u32::from(p.total_parts),
            cid: p.cid.as_str().to_owned(),
            priority: u32::from(p.priority),
            source_addr: p.source_addr.to_string(),
            destination_addr: p.destination_addr.to_string(),
            short_message: p.short_message.clone(),
            data_coding: u32::from(p.data_coding),
            esm_class: u32::from(p.esm_class),
            registered_delivery: u32::from(p.registered_delivery),
            validity_period: p.validity_period.as_ref().map(|s| s.to_string()),
            schedule_delivery_time: p.schedule_delivery_time.as_ref().map(|s| s.to_string()),
            protocol_id: u32::from(p.protocol_id),
            replace_if_present_flag: u32::from(p.replace_if_present_flag),
            sm_default_msg_id: u32::from(p.sm_default_msg_id),
            service_type: p.service_type.to_string(),
            source_addr_ton: u32::from(p.source_addr_ton),
            source_addr_npi: u32::from(p.source_addr_npi),
            dest_addr_ton: u32::from(p.dest_addr_ton),
            dest_addr_npi: u32::from(p.dest_addr_npi),
            custom_tlvs: p.custom_tlvs.iter().map(WireCustomTlv::from).collect(),
            sar_ref: p.sar_ref.map(u32::from),
            created_at: Some(WireTimestamp::from(p.created_at)),
            expires_at: p.expires_at.map(WireTimestamp::from),
            traceparent: p.traceparent.clone(),
            client_ref: p.client_ref.as_ref().map(|s| s.to_string()),
            uid: p.uid.as_ref().map(|s| s.to_string()),
            gid: p.gid.as_ref().map(|s| s.to_string()),
            source_connector: p.source_connector.as_ref().map(|s| s.to_string()),
            unit_rate_micros: p.unit_rate_micros,
            total_charge_micros: p.total_charge_micros,
            tags: p.tags.iter().map(|t| t.to_string()).collect(),
        }
    }
}

impl TryFrom<WireMtPart> for MtPart {
    type Error = StoreError;

    fn try_from(w: WireMtPart) -> StoreResult<Self> {
        let mut custom_tlvs = SmallVec::with_capacity(w.custom_tlvs.len());
        for t in w.custom_tlvs {
            custom_tlvs.push(t.try_into()?);
        }
        let tags: SmallVec<[CompactString; 4]> =
            w.tags.into_iter().map(CompactString::from).collect();
        Ok(Self {
            parent_msg_id: bytes_to_uuid(&w.parent_msg_id, "mt_part.parent_msg_id")?,
            part_no: encode_u8_checked(w.part_no, "mt_part.part_no")?,
            total_parts: encode_u8_checked(w.total_parts, "mt_part.total_parts")?,
            cid: Cid::new_unchecked(w.cid),
            priority: encode_u8_checked(w.priority, "mt_part.priority")?,
            source_addr: CompactString::from(w.source_addr),
            destination_addr: CompactString::from(w.destination_addr),
            short_message: w.short_message,
            data_coding: encode_u8_checked(w.data_coding, "mt_part.data_coding")?,
            esm_class: encode_u8_checked(w.esm_class, "mt_part.esm_class")?,
            registered_delivery: encode_u8_checked(
                w.registered_delivery,
                "mt_part.registered_delivery",
            )?,
            validity_period: w.validity_period.map(CompactString::from),
            schedule_delivery_time: w.schedule_delivery_time.map(CompactString::from),
            protocol_id: encode_u8_checked(w.protocol_id, "mt_part.protocol_id")?,
            replace_if_present_flag: encode_u8_checked(
                w.replace_if_present_flag,
                "mt_part.replace_if_present_flag",
            )?,
            sm_default_msg_id: encode_u8_checked(w.sm_default_msg_id, "mt_part.sm_default_msg_id")?,
            service_type: CompactString::from(w.service_type),
            source_addr_ton: encode_u8_checked(w.source_addr_ton, "mt_part.source_addr_ton")?,
            source_addr_npi: encode_u8_checked(w.source_addr_npi, "mt_part.source_addr_npi")?,
            dest_addr_ton: encode_u8_checked(w.dest_addr_ton, "mt_part.dest_addr_ton")?,
            dest_addr_npi: encode_u8_checked(w.dest_addr_npi, "mt_part.dest_addr_npi")?,
            custom_tlvs,
            sar_ref: w
                .sar_ref
                .map(|r| encode_u16_checked(r, "mt_part.sar_ref"))
                .transpose()?,
            created_at: w
                .created_at
                .ok_or_else(|| StoreError::Codec("missing mt_part.created_at".into()))?
                .try_into()?,
            expires_at: w.expires_at.map(DateTime::<Utc>::try_from).transpose()?,
            traceparent: w.traceparent,
            client_ref: w.client_ref.map(CompactString::from),
            uid: w.uid.map(CompactString::from),
            gid: w.gid.map(CompactString::from),
            source_connector: w.source_connector.map(CompactString::from),
            unit_rate_micros: w.unit_rate_micros,
            total_charge_micros: w.total_charge_micros,
            tags,
        })
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireIngressEnvelope {
    #[prost(bytes = "vec", tag = "1")]
    pub parent_msg_id: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub parts: Vec<WireMtPart>,
    #[prost(message, optional, tag = "3")]
    pub charge: Option<WireChargeToken>,
    #[prost(message, optional, tag = "4")]
    pub dlr_origin: Option<WireDlrOrigin>,
}

impl From<&IngressEnvelope> for WireIngressEnvelope {
    fn from(env: &IngressEnvelope) -> Self {
        Self {
            parent_msg_id: uuid_to_bytes(env.parent_msg_id),
            parts: env.parts.iter().map(WireMtPart::from).collect(),
            charge: env.charge.as_ref().map(WireChargeToken::from),
            dlr_origin: env.dlr_origin.as_ref().map(WireDlrOrigin::from),
        }
    }
}

impl TryFrom<WireIngressEnvelope> for IngressEnvelope {
    type Error = StoreError;

    fn try_from(w: WireIngressEnvelope) -> StoreResult<Self> {
        let mut parts = SmallVec::with_capacity(w.parts.len());
        for p in w.parts {
            parts.push(p.try_into()?);
        }
        Ok(Self {
            parent_msg_id: bytes_to_uuid(&w.parent_msg_id, "ingress.parent_msg_id")?,
            parts,
            charge: w.charge.map(ChargeToken::try_from).transpose()?,
            dlr_origin: w.dlr_origin.map(DlrOrigin::try_from).transpose()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Standalone WAL & DLQ wire messages
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct WireWalIngress {
    #[prost(uint64, tag = "1")]
    pub base_record_id: u64,
    #[prost(message, optional, tag = "2")]
    pub env: Option<WireIngressEnvelope>,
    /// Set on `replay_dlq` re-enqueue entries so crash recovery never re-applies early/escrow charges.
    #[prost(bool, tag = "3")]
    pub skip_early_recovery: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct WireWalRetry {
    #[prost(uint64, tag = "1")]
    pub record_id: u64,
    #[prost(message, optional, tag = "2")]
    pub due: Option<WireTimestamp>,
    #[prost(string, tag = "3")]
    pub reason: String,
    #[prost(uint32, tag = "4")]
    pub attempts: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct WireTerminalAck {
    #[prost(string, optional, tag = "1")]
    pub smsc_msg_id: Option<String>,
    #[prost(uint32, tag = "2")]
    pub status: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct WireTerminalDeadLetter {
    #[prost(string, tag = "1")]
    pub reason: String,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum WireTerminalOutcomeKind {
    #[prost(message, tag = "4")]
    Ack(WireTerminalAck),
    #[prost(message, tag = "5")]
    DeadLetter(WireTerminalDeadLetter),
}

#[derive(Clone, PartialEq, Message)]
pub struct WireLateBill {
    #[prost(string, tag = "1")]
    pub uid: String,
    #[prost(sint64, tag = "2")]
    pub amount_micros: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct WireWalTerminal {
    #[prost(uint64, tag = "1")]
    pub record_id: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub parent_msg_id: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub part_no: u32,
    #[prost(oneof = "WireTerminalOutcomeKind", tags = "4, 5")]
    pub outcome: Option<WireTerminalOutcomeKind>,
    #[prost(message, optional, tag = "6")]
    pub settle_late_bill: Option<WireLateBill>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum WireWalEntryKind {
    #[prost(message, tag = "1")]
    Ingress(WireWalIngress),
    #[prost(message, tag = "2")]
    Retry(WireWalRetry),
    #[prost(message, tag = "3")]
    Terminal(WireWalTerminal),
}

#[derive(Clone, PartialEq, Message)]
pub struct WireWalEntry {
    #[prost(oneof = "WireWalEntryKind", tags = "1, 2, 3")]
    pub kind: Option<WireWalEntryKind>,
}

impl WireWalEntry {
    pub fn encode_wal(&self) -> Vec<u8> {
        encode_framed(MAGIC_WAL, WIRE_VERSION_WAL, self)
    }

    pub fn decode_wal(bytes: &[u8]) -> StoreResult<Self> {
        decode_framed(MAGIC_WAL, WIRE_VERSION_WAL, bytes)
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireDlqRecord {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub cid: String,
    #[prost(bytes = "vec", tag = "3")]
    pub parent_msg_id: Vec<u8>,
    #[prost(uint32, tag = "4")]
    pub part_no: u32,
    #[prost(uint32, tag = "5")]
    pub total_parts: u32,
    #[prost(string, tag = "6")]
    pub uid: String,
    #[prost(string, tag = "7")]
    pub source_addr: String,
    #[prost(string, tag = "8")]
    pub destination_addr: String,
    #[prost(uint32, tag = "9")]
    pub priority: u32,
    #[prost(string, tag = "10")]
    pub reason: String,
    #[prost(message, optional, tag = "11")]
    pub dead_lettered_at: Option<WireTimestamp>,
    #[prost(message, optional, tag = "12")]
    pub part: Option<WireMtPart>,
    #[prost(message, optional, tag = "13")]
    pub charge: Option<WireChargeToken>,
    #[prost(message, optional, tag = "14")]
    pub dlr_origin: Option<WireDlrOrigin>,
}

impl WireDlqRecord {
    pub fn from_parts(
        entry: &DlqEntry,
        part: &MtPart,
        charge: Option<&ChargeToken>,
        dlr_origin: Option<&DlrOrigin>,
    ) -> Self {
        Self {
            id: entry.id.clone(),
            cid: entry.cid.as_str().to_owned(),
            parent_msg_id: uuid_to_bytes(entry.parent_msg_id),
            part_no: u32::from(entry.part_no),
            total_parts: u32::from(entry.total_parts),
            uid: entry.uid.as_str().to_owned(),
            source_addr: entry.source_addr.to_string(),
            destination_addr: entry.destination_addr.to_string(),
            priority: u32::from(entry.priority),
            reason: entry.reason.clone(),
            dead_lettered_at: Some(WireTimestamp::from(entry.dead_lettered_at)),
            part: Some(WireMtPart::from(part)),
            charge: charge.map(WireChargeToken::from),
            dlr_origin: dlr_origin.map(WireDlrOrigin::from),
        }
    }

    pub fn into_parts(
        self,
    ) -> StoreResult<(DlqEntry, MtPart, Option<ChargeToken>, Option<DlrOrigin>)> {
        let entry = DlqEntry {
            id: self.id,
            cid: Cid::new_unchecked(self.cid),
            parent_msg_id: bytes_to_uuid(&self.parent_msg_id, "dlq.parent_msg_id")?,
            part_no: encode_u16_checked(self.part_no, "dlq.part_no")?,
            total_parts: encode_u16_checked(self.total_parts, "dlq.total_parts")?,
            uid: Uid::new_unchecked(self.uid),
            source_addr: CompactString::from(self.source_addr),
            destination_addr: CompactString::from(self.destination_addr),
            priority: encode_u8_checked(self.priority, "dlq.priority")?,
            reason: self.reason,
            dead_lettered_at: self
                .dead_lettered_at
                .ok_or_else(|| StoreError::Codec("missing dlq.dead_lettered_at".into()))?
                .try_into()?,
        };
        let part: MtPart = self
            .part
            .ok_or_else(|| StoreError::Codec("missing dlq.part".into()))?
            .try_into()?;
        let charge = self.charge.map(ChargeToken::try_from).transpose()?;
        let dlr_origin = self.dlr_origin.map(DlrOrigin::try_from).transpose()?;
        Ok((entry, part, charge, dlr_origin))
    }

    pub fn encode_dlq(&self) -> Vec<u8> {
        encode_framed(MAGIC_DLQ, WIRE_VERSION_DLQ, self)
    }

    pub fn decode_dlq(bytes: &[u8]) -> StoreResult<Self> {
        decode_framed(MAGIC_DLQ, WIRE_VERSION_DLQ, bytes)
    }
}

// ---------------------------------------------------------------------------
// DLR correlation & pending origin wire messages (shared by standalone + cluster)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct WireDlrCdrMeta {
    #[prost(string, optional, tag = "1")]
    pub uid: Option<String>,
    #[prost(string, optional, tag = "2")]
    pub gid: Option<String>,
    #[prost(string, optional, tag = "3")]
    pub client_ref: Option<String>,
    #[prost(string, optional, tag = "4")]
    pub source_connector: Option<String>,
    #[prost(string, tag = "5")]
    pub source_addr: String,
    #[prost(string, tag = "6")]
    pub destination_addr: String,
    #[prost(uint32, tag = "7")]
    pub parts: u32,
    #[prost(sint64, tag = "8")]
    pub unit_rate_micros: i64,
    #[prost(sint64, tag = "9")]
    pub total_charge_micros: i64,
    #[prost(string, repeated, tag = "10")]
    pub tags: Vec<String>,
}

impl From<&DlrCdrMeta> for WireDlrCdrMeta {
    fn from(m: &DlrCdrMeta) -> Self {
        Self {
            uid: m.uid.as_ref().map(|s| s.to_string()),
            gid: m.gid.as_ref().map(|s| s.to_string()),
            client_ref: m.client_ref.as_ref().map(|s| s.to_string()),
            source_connector: m.source_connector.as_ref().map(|s| s.to_string()),
            source_addr: m.source_addr.to_string(),
            destination_addr: m.destination_addr.to_string(),
            parts: u32::from(m.parts),
            unit_rate_micros: m.unit_rate_micros,
            total_charge_micros: m.total_charge_micros,
            tags: m.tags.iter().map(|t| t.to_string()).collect(),
        }
    }
}

impl TryFrom<WireDlrCdrMeta> for DlrCdrMeta {
    type Error = StoreError;

    fn try_from(w: WireDlrCdrMeta) -> StoreResult<Self> {
        Ok(Self {
            uid: w.uid.map(CompactString::from),
            gid: w.gid.map(CompactString::from),
            client_ref: w.client_ref.map(CompactString::from),
            source_connector: w.source_connector.map(CompactString::from),
            source_addr: CompactString::from(w.source_addr),
            destination_addr: CompactString::from(w.destination_addr),
            parts: encode_u8_checked(w.parts, "dlr_cdr_meta.parts")?,
            unit_rate_micros: w.unit_rate_micros,
            total_charge_micros: w.total_charge_micros,
            tags: w.tags.into_iter().map(CompactString::from).collect(),
        })
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireDlrRegistration {
    #[prost(bytes = "vec", tag = "1")]
    pub parent_msg_id: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    pub origin: Option<WireDlrOrigin>,
    #[prost(uint64, tag = "3")]
    pub expiry_secs: u64,
    #[prost(message, optional, tag = "4")]
    pub cdr_meta: Option<WireDlrCdrMeta>,
}

impl From<&DlrRegistration> for WireDlrRegistration {
    fn from(r: &DlrRegistration) -> Self {
        Self {
            parent_msg_id: uuid_to_bytes(r.parent_msg_id),
            origin: Some(WireDlrOrigin::from(&r.origin)),
            expiry_secs: r.expiry_secs,
            cdr_meta: r.cdr_meta.as_ref().map(WireDlrCdrMeta::from),
        }
    }
}

impl TryFrom<WireDlrRegistration> for DlrRegistration {
    type Error = StoreError;

    fn try_from(w: WireDlrRegistration) -> StoreResult<Self> {
        Ok(Self {
            parent_msg_id: bytes_to_uuid(&w.parent_msg_id, "dlr_reg.parent_msg_id")?,
            origin: w
                .origin
                .ok_or_else(|| StoreError::Codec("missing dlr_reg.origin".into()))?
                .try_into()?,
            expiry_secs: w.expiry_secs,
            cdr_meta: w.cdr_meta.map(DlrCdrMeta::try_from).transpose()?,
        })
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireStoredDlrRegistration {
    #[prost(message, optional, tag = "1")]
    pub reg: Option<WireDlrRegistration>,
    #[prost(int64, optional, tag = "2")]
    pub expires_at_unix: Option<i64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct WireDlrReceiptRecord {
    #[prost(string, tag = "1")]
    pub id_smsc: String,
    #[prost(string, tag = "2")]
    pub sub: String,
    #[prost(string, tag = "3")]
    pub dlvrd: String,
    #[prost(string, tag = "4")]
    pub submit_date: String,
    #[prost(string, tag = "5")]
    pub done_date: String,
    #[prost(string, tag = "6")]
    pub stat: String,
    #[prost(string, tag = "7")]
    pub err: String,
    #[prost(string, tag = "8")]
    pub text: String,
    #[prost(bool, tag = "9")]
    pub is_final: bool,
}

impl From<&DlrReceiptRecord> for WireDlrReceiptRecord {
    fn from(r: &DlrReceiptRecord) -> Self {
        Self {
            id_smsc: r.id_smsc.to_string(),
            sub: r.sub.to_string(),
            dlvrd: r.dlvrd.to_string(),
            submit_date: r.submit_date.to_string(),
            done_date: r.done_date.to_string(),
            stat: r.stat.to_string(),
            err: r.err.to_string(),
            text: r.text.to_string(),
            is_final: r.is_final,
        }
    }
}

impl From<WireDlrReceiptRecord> for DlrReceiptRecord {
    fn from(w: WireDlrReceiptRecord) -> Self {
        Self {
            id_smsc: CompactString::from(w.id_smsc),
            sub: CompactString::from(w.sub),
            dlvrd: CompactString::from(w.dlvrd),
            submit_date: CompactString::from(w.submit_date),
            done_date: CompactString::from(w.done_date),
            stat: CompactString::from(w.stat),
            err: CompactString::from(w.err),
            text: CompactString::from(w.text),
            is_final: w.is_final,
        }
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireEarlyReceipts {
    #[prost(message, repeated, tag = "1")]
    pub receipts: Vec<WireDlrReceiptRecord>,
}

#[derive(Clone, PartialEq, Message)]
pub struct WireDlrDispatched {}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum WireDlrEntryState {
    #[prost(message, tag = "1")]
    Registered(Box<WireStoredDlrRegistration>),
    #[prost(message, tag = "2")]
    EarlyReceipts(WireEarlyReceipts),
    #[prost(message, tag = "3")]
    Dispatched(WireDlrDispatched),
}

#[derive(Clone, PartialEq, Message)]
pub struct WireDlrEntry {
    #[prost(oneof = "WireDlrEntryState", tags = "1, 2, 3")]
    pub state: Option<WireDlrEntryState>,
}

impl WireDlrEntry {
    pub fn encode_dlr(&self) -> Vec<u8> {
        encode_framed(MAGIC_DLR, WIRE_VERSION_DLR, self)
    }

    pub fn decode_dlr(bytes: &[u8]) -> StoreResult<Self> {
        decode_framed(MAGIC_DLR, WIRE_VERSION_DLR, bytes)
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WirePendingOrigin {
    #[prost(message, optional, tag = "1")]
    pub origin: Option<WireDlrOrigin>,
    #[prost(message, optional, tag = "2")]
    pub expires_at: Option<WireTimestamp>,
}

impl WirePendingOrigin {
    pub fn encode_pending(&self) -> Vec<u8> {
        encode_framed(MAGIC_DLR_PENDING, WIRE_VERSION_DLR_PENDING, self)
    }

    pub fn decode_pending(bytes: &[u8]) -> StoreResult<Self> {
        decode_framed(MAGIC_DLR_PENDING, WIRE_VERSION_DLR_PENDING, bytes)
    }
}

// ---------------------------------------------------------------------------
// Cluster JetStream MT queue & multipart envelope wire messages
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct WireClusterQueuePayload {
    #[prost(message, optional, tag = "1")]
    pub part: Option<WireMtPart>,
    #[prost(message, optional, tag = "2")]
    pub charge: Option<WireChargeToken>,
    #[prost(message, optional, tag = "3")]
    pub dlr_origin: Option<WireDlrOrigin>,
}

impl WireClusterQueuePayload {
    pub fn encode_mt(&self) -> Vec<u8> {
        encode_framed(MAGIC_CLUSTER_MT, WIRE_VERSION_CLUSTER_MT, self)
    }

    pub fn decode_mt(bytes: &[u8]) -> StoreResult<Self> {
        decode_framed(MAGIC_CLUSTER_MT, WIRE_VERSION_CLUSTER_MT, bytes)
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct WireClusterMultipartEnvelope {
    #[prost(message, repeated, tag = "1")]
    pub parts: Vec<WireClusterQueuePayload>,
}

impl WireClusterMultipartEnvelope {
    pub fn encode_multipart(&self) -> Vec<u8> {
        encode_framed(
            MAGIC_CLUSTER_MULTIPART,
            WIRE_VERSION_CLUSTER_MULTIPART,
            self,
        )
    }

    pub fn decode_multipart(bytes: &[u8]) -> StoreResult<Self> {
        decode_framed(
            MAGIC_CLUSTER_MULTIPART,
            WIRE_VERSION_CLUSTER_MULTIPART,
            bytes,
        )
    }
}
