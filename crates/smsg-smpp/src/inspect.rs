//! Byte-offset-annotated SMPP v3.4 / v5.0 PDU wire inspector.
//!
//! Decodes a single SMPP frame while recording exact `[offset_start, offset_end)` byte ranges
//! relative to the PDU start for every header field, mandatory body field, and optional TLV.
//! On truncated or malformed frames, returns all fields successfully decoded up to the error
//! alongside a diagnostic `parse_error` message.

use crate::codec::CodecError;
use crate::pdu::{
    AlertNotification, BindRequest, BindResp, CancelSm, DataSm, DataSmResp, DeliverSm,
    DeliverSmResp, DestinationAddress, Outbind, Pdu, PduBody, PduHeader, QuerySm, QuerySmResp,
    ReplaceSm, SubmitMulti, SubmitMultiResp, SubmitSm, SubmitSmResp, UnsuccessSme,
};
use crate::status::{CommandId, CommandStatus};
use crate::tlv::Tlv;
use bytes::Bytes;
use compact_str::CompactString;

/// Logical section of an SMPP PDU frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldSection {
    Header,
    Body,
    Tlv,
}

impl FieldSection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Body => "body",
            Self::Tlv => "tlv",
        }
    }
}

/// A single wire field with its exact byte range inside the PDU frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotatedField {
    pub section: FieldSection,
    pub name: String,
    pub value: String,
    pub display: String,
    pub offset_start: usize,
    pub offset_end: usize,
    pub description: String,
}

/// An optional TLV parameter with its exact wire byte range inside the PDU frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotatedTlv {
    pub tag: u16,
    pub length: u16,
    pub value: Bytes,
    pub offset_start: usize,
    pub offset_end: usize,
}

/// Result of decoding a single SMPP PDU frame with byte-offset annotations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotatedPdu {
    pub declared_length: Option<u32>,
    pub command_id: Option<CommandId>,
    pub command_status: Option<CommandStatus>,
    pub sequence_number: Option<u32>,
    pub pdu: Option<Pdu>,
    pub fields: Vec<AnnotatedField>,
    pub tlvs: Vec<AnnotatedTlv>,
    pub parse_error: Option<String>,
}

/// Decodes an SMPP PDU frame slice with exact byte-offset annotations for every field and TLV.
///
/// Even when the frame is truncated or malformed, any header or body fields decoded prior to
/// the error are preserved in [`AnnotatedPdu::fields`], and [`AnnotatedPdu::parse_error`] records
/// the failure reason.
pub fn decode_frame_annotated(raw: &[u8]) -> AnnotatedPdu {
    let mut out = AnnotatedPdu {
        declared_length: None,
        command_id: None,
        command_status: None,
        sequence_number: None,
        pdu: None,
        fields: Vec::new(),
        tlvs: Vec::new(),
        parse_error: None,
    };

    if raw.len() < 4 {
        out.parse_error = Some(format!(
            "truncated header: need at least 4 bytes for command_length, got {}",
            raw.len()
        ));
        return out;
    }

    let cmd_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    out.declared_length = Some(cmd_len);
    out.fields.push(AnnotatedField {
        section: FieldSection::Header,
        name: "command_length".to_owned(),
        value: cmd_len.to_string(),
        display: format!("{cmd_len} bytes (0x{cmd_len:08X})"),
        offset_start: 0,
        offset_end: 4,
        description: "Total PDU length in octets including the 16-byte header".to_owned(),
    });

    if raw.len() < 8 {
        out.parse_error = Some(format!(
            "truncated header: need at least 8 bytes for command_id, got {}",
            raw.len()
        ));
        return out;
    }

    let cmd_id_raw = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let command_id = CommandId::from_u32(cmd_id_raw);
    out.command_id = Some(command_id);
    out.fields.push(AnnotatedField {
        section: FieldSection::Header,
        name: "command_id".to_owned(),
        value: format!("0x{cmd_id_raw:08X}"),
        display: format!("{command_id} (0x{cmd_id_raw:08X})"),
        offset_start: 4,
        offset_end: 8,
        description: "SMPP operation identifier (bit 31 set for responses)".to_owned(),
    });

    if raw.len() < 12 {
        out.parse_error = Some(format!(
            "truncated header: need at least 12 bytes for command_status, got {}",
            raw.len()
        ));
        return out;
    }

    let cmd_status_raw = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let command_status = CommandStatus::from_u32(cmd_status_raw);
    out.command_status = Some(command_status);
    out.fields.push(AnnotatedField {
        section: FieldSection::Header,
        name: "command_status".to_owned(),
        value: format!("0x{cmd_status_raw:08X}"),
        display: format!("{command_status} (0x{cmd_status_raw:08X})"),
        offset_start: 8,
        offset_end: 12,
        description: "Outcome of an SMPP request (0x00000000 = ESME_ROK)".to_owned(),
    });

    if raw.len() < PduHeader::LEN {
        out.parse_error = Some(format!(
            "truncated header: need 16 bytes for sequence_number, got {}",
            raw.len()
        ));
        return out;
    }

    let seq = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
    out.sequence_number = Some(seq);
    out.fields.push(AnnotatedField {
        section: FieldSection::Header,
        name: "sequence_number".to_owned(),
        value: seq.to_string(),
        display: format!("{seq} (0x{seq:08X})"),
        offset_start: 12,
        offset_end: 16,
        description: "Correlates an SMPP request with its response".to_owned(),
    });

    if (cmd_len as usize) < PduHeader::LEN {
        out.parse_error = Some(format!(
            "invalid command_length {cmd_len}: must be >= {} bytes",
            PduHeader::LEN
        ));
        return out;
    }

    let truncated_frame = (cmd_len as usize) > raw.len();
    let effective_len = (cmd_len as usize).min(raw.len());
    let frame = Bytes::copy_from_slice(&raw[..effective_len]);
    let header = PduHeader::new(command_id, command_status, seq);

    let mut cur = AnnotatedCursor {
        buf: frame,
        pos: PduHeader::LEN,
        command_id,
        fields: &mut out.fields,
        tlvs: &mut out.tlvs,
    };

    if command_id.is_response() && !command_status.is_ok() && cur.is_empty() {
        if truncated_frame {
            out.parse_error = Some(format!(
                "truncated PDU: command_length declares {cmd_len} bytes, but only {} bytes available",
                raw.len()
            ));
        } else {
            out.pdu = Some(Pdu::new(header, PduBody::Empty));
        }
        return out;
    }

    match decode_annotated_body(&mut cur, command_id) {
        Ok(body) => {
            if truncated_frame {
                out.parse_error = Some(format!(
                    "truncated PDU: command_length declares {cmd_len} bytes, but only {} bytes available",
                    raw.len()
                ));
            } else {
                out.pdu = Some(Pdu::new(header, body));
            }
        }
        Err(err) => {
            out.parse_error = Some(if truncated_frame {
                format!(
                    "truncated PDU (declared {cmd_len} bytes, available {} bytes): {err}",
                    raw.len()
                )
            } else {
                err.to_string()
            });
        }
    }

    out
}

struct AnnotatedCursor<'a> {
    buf: Bytes,
    pos: usize,
    command_id: CommandId,
    fields: &'a mut Vec<AnnotatedField>,
    tlvs: &'a mut Vec<AnnotatedTlv>,
}

impl AnnotatedCursor<'_> {
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn slice_remaining(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn read_u8(&mut self, name: impl Into<String>, desc: &str) -> Result<u8, CodecError> {
        self.read_u8_fmt(name, desc, |v| format!("{v} (0x{v:02X})"))
    }

    fn read_u8_fmt(
        &mut self,
        name: impl Into<String>,
        desc: &str,
        fmt: impl FnOnce(u8) -> String,
    ) -> Result<u8, CodecError> {
        if self.remaining() < 1 {
            return Err(CodecError::TruncatedBody {
                command_id: self.command_id,
                needed: 1,
                remaining: 0,
            });
        }
        let start = self.pos;
        let v = self.buf[self.pos];
        self.pos += 1;
        self.fields.push(AnnotatedField {
            section: FieldSection::Body,
            name: name.into(),
            value: v.to_string(),
            display: fmt(v),
            offset_start: start,
            offset_end: self.pos,
            description: desc.to_owned(),
        });
        Ok(v)
    }

    fn read_u32_status(
        &mut self,
        name: impl Into<String>,
        desc: &str,
    ) -> Result<CommandStatus, CodecError> {
        if self.remaining() < 4 {
            return Err(CodecError::TruncatedBody {
                command_id: self.command_id,
                needed: 4,
                remaining: self.remaining(),
            });
        }
        let start = self.pos;
        let raw = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        let status = CommandStatus::from_u32(raw);
        self.fields.push(AnnotatedField {
            section: FieldSection::Body,
            name: name.into(),
            value: format!("0x{raw:08X}"),
            display: format!("{status} (0x{raw:08X})"),
            offset_start: start,
            offset_end: self.pos,
            description: desc.to_owned(),
        });
        Ok(status)
    }

    fn read_cstring(
        &mut self,
        name: impl Into<String>,
        desc: &str,
    ) -> Result<CompactString, CodecError> {
        let start = self.pos;
        let rem = self.slice_remaining();
        let nul_idx = rem
            .iter()
            .position(|&b| b == 0)
            .ok_or(CodecError::UnterminatedCString {
                command_id: self.command_id,
            })?;
        let raw = &rem[..nul_idx];
        let s = match std::str::from_utf8(raw) {
            Ok(valid) => CompactString::new(valid),
            Err(_) => CompactString::from(String::from_utf8_lossy(raw)),
        };
        self.pos += nul_idx + 1;
        let display = if s.is_empty() {
            "(empty)".to_owned()
        } else {
            format!("\"{s}\"")
        };
        self.fields.push(AnnotatedField {
            section: FieldSection::Body,
            name: name.into(),
            value: s.to_string(),
            display,
            offset_start: start,
            offset_end: self.pos,
            description: desc.to_owned(),
        });
        Ok(s)
    }

    fn read_bytes(
        &mut self,
        len: usize,
        name: impl Into<String>,
        desc: &str,
    ) -> Result<Bytes, CodecError> {
        if self.remaining() < len {
            return Err(CodecError::TruncatedBody {
                command_id: self.command_id,
                needed: len,
                remaining: self.remaining(),
            });
        }
        let start = self.pos;
        let slice = self.buf.slice(self.pos..self.pos + len);
        self.pos += len;
        let hex_str = bytes_to_hex_spaced(&slice);
        self.fields.push(AnnotatedField {
            section: FieldSection::Body,
            name: name.into(),
            value: hex_str.clone(),
            display: if slice.is_empty() {
                "(0 bytes)".to_owned()
            } else {
                format!("{} bytes: {hex_str}", slice.len())
            },
            offset_start: start,
            offset_end: self.pos,
            description: desc.to_owned(),
        });
        Ok(slice)
    }

    fn read_tlvs(&mut self) -> Result<Vec<Tlv>, CodecError> {
        // Precompute the end of non-zero bytes once (O(N) total) so trailing-zero check is O(1).
        let non_zero_end = self.buf[self.pos..]
            .iter()
            .rposition(|&b| b != 0)
            .map_or(self.pos, |idx| self.pos + idx + 1);
        let mut out = Vec::new();
        while self.remaining() >= 4 {
            if self.pos >= non_zero_end {
                let start = self.pos;
                let end = self.buf.len();
                self.fields.push(AnnotatedField {
                    section: FieldSection::Tlv,
                    name: "trailing_padding".to_owned(),
                    value: bytes_to_hex_spaced(&self.buf[start..end]),
                    display: format!("{} NUL padding bytes (carrier leniency)", end - start),
                    offset_start: start,
                    offset_end: end,
                    description:
                        "Trailing zero padding bytes ignored by smsg-smpp leniency rule #1"
                            .to_owned(),
                });
                self.pos = end;
                break;
            }
            if out.len() >= crate::codec::MAX_TLVS_PER_PDU {
                return Err(CodecError::TooManyTlvs {
                    max: crate::codec::MAX_TLVS_PER_PDU,
                });
            }
            let tlv_start = self.pos;
            let tag = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
            let len_u16 = u16::from_be_bytes([self.buf[self.pos + 2], self.buf[self.pos + 3]]);
            let len = len_u16 as usize;
            self.pos += 4;
            if self.remaining() < len {
                return Err(CodecError::TruncatedTlv {
                    tag,
                    declared: len,
                    remaining: self.remaining(),
                });
            }
            let value = self.buf.slice(self.pos..self.pos + len);
            self.pos += len;
            let tlv_end = self.pos;
            self.tlvs.push(AnnotatedTlv {
                tag,
                length: len_u16,
                value: value.clone(),
                offset_start: tlv_start,
                offset_end: tlv_end,
            });
            out.push(Tlv { tag, value });
        }
        if self.remaining() > 0 {
            let start = self.pos;
            let end = self.buf.len();
            self.fields.push(AnnotatedField {
                section: FieldSection::Tlv,
                name: "trailing_padding".to_owned(),
                value: bytes_to_hex_spaced(&self.buf[start..end]),
                display: format!("{} trailing padding bytes (carrier leniency)", end - start),
                offset_start: start,
                offset_end: end,
                description: "Trailing <4 padding bytes ignored by smsg-smpp leniency rule #1"
                    .to_owned(),
            });
            self.pos = end;
        }
        Ok(out)
    }
}

fn decode_annotated_body(
    cur: &mut AnnotatedCursor<'_>,
    command_id: CommandId,
) -> Result<PduBody, CodecError> {
    let body = match command_id {
        CommandId::GenericNack
        | CommandId::Unbind
        | CommandId::UnbindResp
        | CommandId::EnquireLink
        | CommandId::EnquireLinkResp
        | CommandId::CancelSmResp
        | CommandId::ReplaceSmResp => {
            if !cur.is_empty() {
                let start = cur.pos;
                let end = cur.buf.len();
                cur.fields.push(AnnotatedField {
                    section: FieldSection::Body,
                    name: "trailing_padding".to_owned(),
                    value: bytes_to_hex_spaced(&cur.buf[start..end]),
                    display: format!("{} trailing bytes ignored", end - start),
                    offset_start: start,
                    offset_end: end,
                    description: "Trailing padding bytes ignored on header-only PDU".to_owned(),
                });
                cur.pos = end;
            }
            PduBody::Empty
        }

        CommandId::BindReceiver | CommandId::BindTransmitter | CommandId::BindTransceiver => {
            let system_id = cur.read_cstring("system_id", "ESME account identifier")?;
            let password = cur.read_cstring("password", "ESME authentication password")?;
            let system_type = cur.read_cstring("system_type", "ESME system category")?;
            let interface_version = cur.read_u8_fmt(
                "interface_version",
                "SMPP protocol version (0x34 = v3.4, 0x50 = v5.0)",
                format_interface_version,
            )?;
            let addr_ton = cur.read_u8_fmt("addr_ton", "Address range TON", format_ton)?;
            let addr_npi = cur.read_u8_fmt("addr_npi", "Address range NPI", format_npi)?;
            let address_range =
                cur.read_cstring("address_range", "ESME address range regular expression")?;
            PduBody::BindRequest(BindRequest {
                system_id,
                password,
                system_type,
                interface_version,
                addr_ton,
                addr_npi,
                address_range,
            })
        }

        CommandId::BindReceiverResp
        | CommandId::BindTransmitterResp
        | CommandId::BindTransceiverResp => {
            if cur.is_empty() {
                PduBody::Empty
            } else {
                let system_id = cur.read_cstring("system_id", "SMSC identifier")?;
                let tlvs = cur.read_tlvs()?;
                PduBody::BindResp(BindResp { system_id, tlvs })
            }
        }

        CommandId::Outbind => {
            let system_id = cur.read_cstring("system_id", "SMSC identifier")?;
            let password = cur.read_cstring("password", "Outbind password")?;
            PduBody::Outbind(Outbind {
                system_id,
                password,
            })
        }

        CommandId::SubmitSm => {
            let service_type = cur.read_cstring("service_type", "SMS application service type")?;
            let source_addr_ton =
                cur.read_u8_fmt("source_addr_ton", "Source address TON", format_ton)?;
            let source_addr_npi =
                cur.read_u8_fmt("source_addr_npi", "Source address NPI", format_npi)?;
            let source_addr = cur.read_cstring("source_addr", "Originating address / Sender ID")?;
            let dest_addr_ton =
                cur.read_u8_fmt("dest_addr_ton", "Destination address TON", format_ton)?;
            let dest_addr_npi =
                cur.read_u8_fmt("dest_addr_npi", "Destination address NPI", format_npi)?;
            let destination_addr =
                cur.read_cstring("destination_addr", "Recipient MSISDN / short code")?;
            let esm_class = cur.read_u8_fmt(
                "esm_class",
                "Message mode, message type (DLR), and GSM features (UDHI/Reply Path)",
                format_esm_class,
            )?;
            let protocol_id = cur.read_u8("protocol_id", "GSM TP-PID protocol identifier")?;
            let priority_flag = cur.read_u8("priority_flag", "Message priority level (0..=3)")?;
            let schedule_delivery_time = cur.read_cstring(
                "schedule_delivery_time",
                "Scheduled delivery timestamp (YYMMDDhhmmsstnn[+-R]) or empty for immediate",
            )?;
            let validity_period = cur.read_cstring(
                "validity_period",
                "Message expiry timestamp (YYMMDDhhmmsstnn[+-R]) or empty for SMSC default",
            )?;
            let registered_delivery = cur.read_u8_fmt(
                "registered_delivery",
                "Delivery receipt and SME acknowledgement request bitmask",
                format_registered_delivery,
            )?;
            let replace_if_present_flag = cur.read_u8(
                "replace_if_present_flag",
                "Replace existing message with same source/dest (0=No, 1=Yes)",
            )?;
            let data_coding = cur.read_u8_fmt(
                "data_coding",
                "Message encoding scheme (DCS)",
                format_data_coding,
            )?;
            let sm_default_msg_id = cur.read_u8(
                "sm_default_msg_id",
                "Predefined SMSC canned message ID (0 = unused)",
            )?;
            let sm_length = cur.read_u8(
                "sm_length",
                "Length in octets of the short_message field (0..=254)",
            )? as usize;
            let short_message = cur.read_bytes(
                sm_length,
                "short_message",
                "Raw message octets (may start with UDH when esm_class & 0x40 != 0)",
            )?;
            let tlvs = cur.read_tlvs()?;
            PduBody::SubmitSm(Box::new(SubmitSm {
                service_type,
                source_addr_ton,
                source_addr_npi,
                source_addr,
                dest_addr_ton,
                dest_addr_npi,
                destination_addr,
                esm_class,
                protocol_id,
                priority_flag,
                schedule_delivery_time,
                validity_period,
                registered_delivery,
                replace_if_present_flag,
                data_coding,
                sm_default_msg_id,
                short_message,
                tlvs,
            }))
        }

        CommandId::SubmitSmResp => {
            if cur.is_empty() {
                PduBody::Empty
            } else {
                let message_id =
                    cur.read_cstring("message_id", "SMSC-assigned message identifier")?;
                let tlvs = cur.read_tlvs()?;
                PduBody::SubmitSmResp(SubmitSmResp { message_id, tlvs })
            }
        }

        CommandId::DeliverSm => {
            let service_type = cur.read_cstring("service_type", "SMS application service type")?;
            let source_addr_ton =
                cur.read_u8_fmt("source_addr_ton", "Source address TON", format_ton)?;
            let source_addr_npi =
                cur.read_u8_fmt("source_addr_npi", "Source address NPI", format_npi)?;
            let source_addr = cur.read_cstring("source_addr", "Originating address")?;
            let dest_addr_ton =
                cur.read_u8_fmt("dest_addr_ton", "Destination address TON", format_ton)?;
            let dest_addr_npi =
                cur.read_u8_fmt("dest_addr_npi", "Destination address NPI", format_npi)?;
            let destination_addr = cur.read_cstring("destination_addr", "Destination address")?;
            let esm_class = cur.read_u8_fmt(
                "esm_class",
                "Message mode, delivery receipt bit (0x04), and UDHI bit (0x40)",
                format_esm_class,
            )?;
            let protocol_id = cur.read_u8("protocol_id", "GSM TP-PID protocol identifier")?;
            let priority_flag = cur.read_u8("priority_flag", "Message priority level")?;
            let schedule_delivery_time =
                cur.read_cstring("schedule_delivery_time", "Reserved (NULL in deliver_sm)")?;
            let validity_period =
                cur.read_cstring("validity_period", "Reserved (NULL in deliver_sm)")?;
            let registered_delivery = cur.read_u8_fmt(
                "registered_delivery",
                "SME acknowledgement request bitmask",
                format_registered_delivery,
            )?;
            let replace_if_present_flag =
                cur.read_u8("replace_if_present_flag", "Reserved (0 in deliver_sm)")?;
            let data_coding = cur.read_u8_fmt(
                "data_coding",
                "Message encoding scheme (DCS)",
                format_data_coding,
            )?;
            let sm_default_msg_id =
                cur.read_u8("sm_default_msg_id", "Reserved (0 in deliver_sm)")?;
            let sm_length =
                cur.read_u8("sm_length", "Length in octets of the short_message field")? as usize;
            let short_message = cur.read_bytes(
                sm_length,
                "short_message",
                "MO payload or SMSC Delivery Receipt text",
            )?;
            let tlvs = cur.read_tlvs()?;
            PduBody::DeliverSm(Box::new(DeliverSm {
                service_type,
                source_addr_ton,
                source_addr_npi,
                source_addr,
                dest_addr_ton,
                dest_addr_npi,
                destination_addr,
                esm_class,
                protocol_id,
                priority_flag,
                schedule_delivery_time,
                validity_period,
                registered_delivery,
                replace_if_present_flag,
                data_coding,
                sm_default_msg_id,
                short_message,
                tlvs,
            }))
        }

        CommandId::DeliverSmResp => {
            if cur.is_empty() {
                PduBody::Empty
            } else {
                let message_id =
                    cur.read_cstring("message_id", "Unused (NULL in deliver_sm_resp)")?;
                let tlvs = cur.read_tlvs()?;
                PduBody::DeliverSmResp(DeliverSmResp { message_id, tlvs })
            }
        }

        CommandId::DataSm => {
            let service_type = cur.read_cstring("service_type", "SMS application service type")?;
            let source_addr_ton =
                cur.read_u8_fmt("source_addr_ton", "Source address TON", format_ton)?;
            let source_addr_npi =
                cur.read_u8_fmt("source_addr_npi", "Source address NPI", format_npi)?;
            let source_addr = cur.read_cstring("source_addr", "Originating address")?;
            let dest_addr_ton =
                cur.read_u8_fmt("dest_addr_ton", "Destination address TON", format_ton)?;
            let dest_addr_npi =
                cur.read_u8_fmt("dest_addr_npi", "Destination address NPI", format_npi)?;
            let destination_addr = cur.read_cstring("destination_addr", "Destination address")?;
            let esm_class = cur.read_u8_fmt(
                "esm_class",
                "Message mode, delivery receipt bit, and GSM features",
                format_esm_class,
            )?;
            let registered_delivery = cur.read_u8_fmt(
                "registered_delivery",
                "Delivery receipt request bitmask",
                format_registered_delivery,
            )?;
            let data_coding = cur.read_u8_fmt(
                "data_coding",
                "Message encoding scheme (DCS)",
                format_data_coding,
            )?;
            let tlvs = cur.read_tlvs()?;
            PduBody::DataSm(Box::new(DataSm {
                service_type,
                source_addr_ton,
                source_addr_npi,
                source_addr,
                dest_addr_ton,
                dest_addr_npi,
                destination_addr,
                esm_class,
                registered_delivery,
                data_coding,
                tlvs,
            }))
        }

        CommandId::DataSmResp => {
            if cur.is_empty() {
                PduBody::Empty
            } else {
                let message_id =
                    cur.read_cstring("message_id", "SMSC-assigned message identifier")?;
                let tlvs = cur.read_tlvs()?;
                PduBody::DataSmResp(DataSmResp { message_id, tlvs })
            }
        }

        CommandId::QuerySm => {
            let message_id = cur.read_cstring("message_id", "Message ID to query")?;
            let source_addr_ton =
                cur.read_u8_fmt("source_addr_ton", "Source address TON", format_ton)?;
            let source_addr_npi =
                cur.read_u8_fmt("source_addr_npi", "Source address NPI", format_npi)?;
            let source_addr = cur.read_cstring("source_addr", "Original source address")?;
            PduBody::QuerySm(QuerySm {
                message_id,
                source_addr_ton,
                source_addr_npi,
                source_addr,
            })
        }

        CommandId::QuerySmResp => {
            if cur.is_empty() {
                PduBody::Empty
            } else {
                let message_id = cur.read_cstring("message_id", "Queried message ID")?;
                let final_date =
                    cur.read_cstring("final_date", "Final delivery state timestamp")?;
                let message_state = cur.read_u8_fmt(
                    "message_state",
                    "Current SMSC message state",
                    format_message_state,
                )?;
                let error_code = cur.read_u8("error_code", "Network-specific error code")?;
                PduBody::QuerySmResp(QuerySmResp {
                    message_id,
                    final_date,
                    message_state,
                    error_code,
                })
            }
        }

        CommandId::CancelSm => {
            let service_type = cur.read_cstring("service_type", "Service type filter")?;
            let message_id = cur.read_cstring("message_id", "Message ID to cancel")?;
            let source_addr_ton =
                cur.read_u8_fmt("source_addr_ton", "Source address TON", format_ton)?;
            let source_addr_npi =
                cur.read_u8_fmt("source_addr_npi", "Source address NPI", format_npi)?;
            let source_addr = cur.read_cstring("source_addr", "Original source address")?;
            let dest_addr_ton =
                cur.read_u8_fmt("dest_addr_ton", "Destination address TON", format_ton)?;
            let dest_addr_npi =
                cur.read_u8_fmt("dest_addr_npi", "Destination address NPI", format_npi)?;
            let destination_addr = cur.read_cstring("destination_addr", "Destination address")?;
            PduBody::CancelSm(CancelSm {
                service_type,
                message_id,
                source_addr_ton,
                source_addr_npi,
                source_addr,
                dest_addr_ton,
                dest_addr_npi,
                destination_addr,
            })
        }

        CommandId::ReplaceSm => {
            let message_id = cur.read_cstring("message_id", "Message ID to replace")?;
            let source_addr_ton =
                cur.read_u8_fmt("source_addr_ton", "Source address TON", format_ton)?;
            let source_addr_npi =
                cur.read_u8_fmt("source_addr_npi", "Source address NPI", format_npi)?;
            let source_addr = cur.read_cstring("source_addr", "Original source address")?;
            let schedule_delivery_time =
                cur.read_cstring("schedule_delivery_time", "New scheduled delivery time")?;
            let validity_period = cur.read_cstring("validity_period", "New validity period")?;
            let registered_delivery = cur.read_u8_fmt(
                "registered_delivery",
                "New registered_delivery bitmask",
                format_registered_delivery,
            )?;
            let sm_default_msg_id = cur.read_u8("sm_default_msg_id", "Canned message ID")?;
            let sm_length =
                cur.read_u8("sm_length", "Length in octets of replacement short_message")? as usize;
            let short_message =
                cur.read_bytes(sm_length, "short_message", "Replacement message octets")?;
            PduBody::ReplaceSm(Box::new(ReplaceSm {
                message_id,
                source_addr_ton,
                source_addr_npi,
                source_addr,
                schedule_delivery_time,
                validity_period,
                registered_delivery,
                sm_default_msg_id,
                short_message,
            }))
        }

        CommandId::SubmitMulti => {
            let service_type = cur.read_cstring("service_type", "SMS application service type")?;
            let source_addr_ton =
                cur.read_u8_fmt("source_addr_ton", "Source address TON", format_ton)?;
            let source_addr_npi =
                cur.read_u8_fmt("source_addr_npi", "Source address NPI", format_npi)?;
            let source_addr = cur.read_cstring("source_addr", "Originating address")?;
            let num_dests = cur.read_u8(
                "number_of_dests",
                "Number of destination addresses (1..=254)",
            )? as usize;
            let mut dest_addresses = Vec::with_capacity(num_dests);
            for i in 0..num_dests {
                let flag = cur.read_u8(
                    format!("dest_address[{i}].dest_flag"),
                    "Destination type (1 = SME Address, 2 = Distribution List)",
                )?;
                match flag {
                    1 => {
                        let dest_addr_ton = cur.read_u8_fmt(
                            format!("dest_address[{i}].dest_addr_ton"),
                            "Destination address TON",
                            format_ton,
                        )?;
                        let dest_addr_npi = cur.read_u8_fmt(
                            format!("dest_address[{i}].dest_addr_npi"),
                            "Destination address NPI",
                            format_npi,
                        )?;
                        let destination_addr = cur.read_cstring(
                            format!("dest_address[{i}].destination_addr"),
                            "SME destination address",
                        )?;
                        dest_addresses.push(DestinationAddress::SmeAddress {
                            dest_addr_ton,
                            dest_addr_npi,
                            destination_addr,
                        });
                    }
                    2 => {
                        let dl_name = cur.read_cstring(
                            format!("dest_address[{i}].dl_name"),
                            "Distribution list name",
                        )?;
                        dest_addresses.push(DestinationAddress::DistributionList { dl_name });
                    }
                    other => return Err(CodecError::InvalidDestFlag { flag: other }),
                }
            }
            let esm_class = cur.read_u8_fmt(
                "esm_class",
                "Message mode and GSM features",
                format_esm_class,
            )?;
            let protocol_id = cur.read_u8("protocol_id", "GSM TP-PID protocol identifier")?;
            let priority_flag = cur.read_u8("priority_flag", "Message priority level")?;
            let schedule_delivery_time =
                cur.read_cstring("schedule_delivery_time", "Scheduled delivery timestamp")?;
            let validity_period =
                cur.read_cstring("validity_period", "Message expiry timestamp")?;
            let registered_delivery = cur.read_u8_fmt(
                "registered_delivery",
                "Delivery receipt request bitmask",
                format_registered_delivery,
            )?;
            let replace_if_present_flag =
                cur.read_u8("replace_if_present_flag", "Replace if present flag")?;
            let data_coding = cur.read_u8_fmt(
                "data_coding",
                "Message encoding scheme (DCS)",
                format_data_coding,
            )?;
            let sm_default_msg_id = cur.read_u8("sm_default_msg_id", "Canned message ID")?;
            let sm_length = cur.read_u8("sm_length", "Length in octets of short_message")? as usize;
            let short_message = cur.read_bytes(sm_length, "short_message", "Message octets")?;
            let tlvs = cur.read_tlvs()?;
            PduBody::SubmitMulti(Box::new(SubmitMulti {
                service_type,
                source_addr_ton,
                source_addr_npi,
                source_addr,
                dest_addresses,
                esm_class,
                protocol_id,
                priority_flag,
                schedule_delivery_time,
                validity_period,
                registered_delivery,
                replace_if_present_flag,
                data_coding,
                sm_default_msg_id,
                short_message,
                tlvs,
            }))
        }

        CommandId::SubmitMultiResp => {
            if cur.is_empty() {
                PduBody::Empty
            } else {
                let message_id =
                    cur.read_cstring("message_id", "SMSC-assigned message identifier")?;
                let no_unsuccess = cur.read_u8(
                    "no_unsuccess",
                    "Number of destinations that failed submission",
                )? as usize;
                let mut unsuccess_smes = Vec::with_capacity(no_unsuccess);
                for i in 0..no_unsuccess {
                    let dest_addr_ton = cur.read_u8_fmt(
                        format!("unsuccess_sme[{i}].dest_addr_ton"),
                        "Failed destination TON",
                        format_ton,
                    )?;
                    let dest_addr_npi = cur.read_u8_fmt(
                        format!("unsuccess_sme[{i}].dest_addr_npi"),
                        "Failed destination NPI",
                        format_npi,
                    )?;
                    let destination_addr = cur.read_cstring(
                        format!("unsuccess_sme[{i}].destination_addr"),
                        "Failed destination address",
                    )?;
                    let error_status_code = cur.read_u32_status(
                        format!("unsuccess_sme[{i}].error_status_code"),
                        "SMPP error status for this destination",
                    )?;
                    unsuccess_smes.push(UnsuccessSme {
                        dest_addr_ton,
                        dest_addr_npi,
                        destination_addr,
                        error_status_code,
                    });
                }
                PduBody::SubmitMultiResp(SubmitMultiResp {
                    message_id,
                    unsuccess_smes,
                })
            }
        }

        CommandId::AlertNotification => {
            let source_addr_ton =
                cur.read_u8_fmt("source_addr_ton", "Source address TON", format_ton)?;
            let source_addr_npi =
                cur.read_u8_fmt("source_addr_npi", "Source address NPI", format_npi)?;
            let source_addr = cur.read_cstring("source_addr", "Available MS address")?;
            let esme_addr_ton = cur.read_u8_fmt("esme_addr_ton", "ESME address TON", format_ton)?;
            let esme_addr_npi = cur.read_u8_fmt("esme_addr_npi", "ESME address NPI", format_npi)?;
            let esme_addr = cur.read_cstring("esme_addr", "Target ESME address")?;
            let tlvs = cur.read_tlvs()?;
            PduBody::AlertNotification(AlertNotification {
                source_addr_ton,
                source_addr_npi,
                source_addr,
                esme_addr_ton,
                esme_addr_npi,
                esme_addr,
                tlvs,
            })
        }

        CommandId::Other(_) => {
            let rem = cur.remaining();
            let raw = cur.read_bytes(rem, "raw_body", "Unrecognized command_id raw payload")?;
            PduBody::Raw(raw)
        }
    };

    Ok(body)
}

fn bytes_to_hex_spaced(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(3));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(s, "{b:02X}");
    }
    s
}

fn format_ton(v: u8) -> String {
    let label = match v {
        0 => "Unknown",
        1 => "International",
        2 => "National",
        3 => "Network Specific",
        4 => "Subscriber Number",
        5 => "Alphanumeric",
        6 => "Abbreviated",
        _ => "Reserved",
    };
    format!("{v} ({label})")
}

fn format_npi(v: u8) -> String {
    let label = match v {
        0 => "Unknown",
        1 => "ISDN / E.164",
        3 => "Data (X.121)",
        4 => "Telex (F.69)",
        6 => "Land Mobile (E.212)",
        8 => "National",
        9 => "Private",
        10 => "ERMES",
        14 => "Internet (IP)",
        18 => "WAP Client ID",
        _ => "Reserved",
    };
    format!("{v} ({label})")
}

fn format_interface_version(v: u8) -> String {
    match v {
        0x33 => "0x33 (SMPP v3.3)".to_owned(),
        0x34 => "0x34 (SMPP v3.4)".to_owned(),
        0x50 => "0x50 (SMPP v5.0)".to_owned(),
        _ => format!("0x{v:02X} ({v})"),
    }
}

fn format_esm_class(v: u8) -> String {
    let mode = match v & 0x03 {
        0 => "Default",
        1 => "Datagram",
        2 => "Forward",
        3 => "Store & Forward",
        _ => unreachable!(),
    };
    let mut flags = Vec::new();
    match v & 0x3C {
        0x04 => flags.push("SMSC Delivery Receipt"),
        0x08 => flags.push("SME Delivery Ack"),
        0x10 => flags.push("SME Manual Ack"),
        0x18 => flags.push("Conversation Abort"),
        0x20 => flags.push("Intermediate Notification"),
        _ => {}
    }
    if (v & 0x40) != 0 {
        flags.push("UDHI");
    }
    if (v & 0x80) != 0 {
        flags.push("Reply Path");
    }
    if flags.is_empty() {
        format!("0x{v:02X} ({mode})")
    } else {
        format!("0x{v:02X} ({mode} | {})", flags.join(", "))
    }
}

fn format_registered_delivery(v: u8) -> String {
    let dlr = match v & 0x03 {
        0 => "No SMSC DLR",
        1 => "DLR on success & failure",
        2 => "DLR on failure only",
        3 => "DLR on success only",
        _ => unreachable!(),
    };
    let mut extra = Vec::new();
    if (v & 0x04) != 0 {
        extra.push("SME Delivery Ack");
    }
    if (v & 0x08) != 0 {
        extra.push("SME User Ack");
    }
    if (v & 0x10) != 0 {
        extra.push("Intermediate Notification");
    }
    if extra.is_empty() {
        format!("0x{v:02X} ({dlr})")
    } else {
        format!("0x{v:02X} ({dlr} | {})", extra.join(", "))
    }
}

fn format_data_coding(v: u8) -> String {
    let label = match v {
        0x00 => "SMSC Default / GSM-7",
        0x01 => "IA5 / ASCII",
        0x02 => "Octet Unspecified (8-bit binary)",
        0x03 => "ISO-8859-1 (Latin-1)",
        0x04 => "Octet Unspecified (8-bit binary)",
        0x05 => "JIS (X 0208-1990)",
        0x06 => "ISO-8859-5 (Cyrillic)",
        0x07 => "ISO-8859-8 (Latin/Hebrew)",
        0x08 => "UCS-2 / UTF-16BE",
        0x09 => "Pictogram",
        0x0A => "ISO-2022-JP",
        0x0D => "Extended Kanji JIS (EUC-JP)",
        0x0E => "KS C 5601 (EUC-KR)",
        0x10 => "GSM-7 Class 0 (Flash SMS)",
        0x14 => "8-bit Binary Class 0 (Flash)",
        0x18 => "UCS-2 Class 0 (Flash SMS)",
        0xF0 => "GSM-7 Class 0 (Flash, 0xF0 mask)",
        0xF4 => "8-bit Binary Class 0",
        0xF5 => "8-bit Binary Class 1 (WAP Push)",
        0xF6 => "8-bit Binary Class 2 (SIM Data)",
        _ => "Other / Message Class",
    };
    format!("0x{v:02X} ({label})")
}

fn format_message_state(v: u8) -> String {
    let label = match v {
        0 => "SCHEDULED",
        1 => "ENROUTE",
        2 => "DELIVERED",
        3 => "EXPIRED",
        4 => "DELETED",
        5 => "UNDELIVERABLE",
        6 => "ACCEPTED",
        7 => "UNKNOWN",
        8 => "REJECTED",
        9 => "SKIPPED",
        _ => "RESERVED",
    };
    format!("{v} ({label})")
}
