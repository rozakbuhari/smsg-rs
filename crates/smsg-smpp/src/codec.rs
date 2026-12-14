use crate::pdu::{
    AlertNotification, BindRequest, BindResp, CancelSm, DataSm, DataSmResp, DeliverSm,
    DeliverSmResp, DestinationAddress, Outbind, Pdu, PduBody, PduHeader, QuerySm, QuerySmResp,
    ReplaceSm, SubmitMulti, SubmitMultiResp, SubmitSm, SubmitSmResp, UnsuccessSme,
};
use crate::status::{CommandId, CommandStatus};
use crate::tlv::Tlv;
use bytes::{BufMut, Bytes, BytesMut};
use compact_str::CompactString;
use std::io;
use thiserror::Error;
#[cfg(feature = "session")]
use tokio_util::codec::{Decoder, Encoder};

pub const DEFAULT_MAX_FRAME: usize = 65_536;
/// Maximum `short_message` length in SMPP v3.4 §4.4.1 (use `message_payload` TLV `0x0424` for longer payloads).
pub const MAX_SHORT_MESSAGE_LEN: usize = 254;
/// Maximum destination / unsuccessful SME count in `submit_multi` / `submit_multi_resp` (SMPP v3.4 §4.5.1/§4.5.2).
pub const MAX_DEST_ADDRESSES: usize = 254;
/// Maximum number of optional TLVs accepted in a single SMPP PDU (prevents TLV flood / O(N²) DoS).
pub const MAX_TLVS_PER_PDU: usize = 256;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("invalid SMPP command_length {length} (must be in 16..={max_frame})")]
    InvalidCommandLength { length: u32, max_frame: usize },
    #[error("truncated PDU body for {command_id}: needed {needed} bytes, remaining {remaining}")]
    TruncatedBody {
        command_id: CommandId,
        needed: usize,
        remaining: usize,
    },
    #[error("unterminated C-Octet string in {command_id}")]
    UnterminatedCString { command_id: CommandId },
    #[error("C-Octet string contains embedded NUL byte")]
    EmbeddedNulInCString,
    #[error("truncated TLV 0x{tag:04x}: declared length {declared}, remaining {remaining}")]
    TruncatedTlv {
        tag: u16,
        declared: usize,
        remaining: usize,
    },
    #[error("invalid destination flag {flag} in submit_multi")]
    InvalidDestFlag { flag: u8 },
    #[error("short_message length {0} exceeds 254 bytes (use message_payload TLV 0x0424)")]
    ShortMessageTooLong(usize),
    #[error("destination/unsuccess list length {0} exceeds SMPP maximum of 254")]
    TooManyDestinations(usize),
    #[error("TLV 0x{tag:04x} length {len} exceeds u16::MAX")]
    TlvTooLong { tag: u16, len: usize },
    #[error("PDU contains more than {max} optional TLVs")]
    TooManyTlvs { max: usize },
    #[error("encoded PDU length {len} exceeds max_frame {max_frame}")]
    FrameTooLarge { len: usize, max_frame: usize },
    #[error("mismatched PDU header {command_id} and body variant")]
    MismatchedBody { command_id: CommandId },
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Zero-copy SMPP v3.4/v5.0 frame codec implementing all 9 carrier leniency rules.
#[derive(Debug, Clone)]
pub struct SmppCodec {
    max_frame: usize,
}

impl Default for SmppCodec {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAME)
    }
}

impl SmppCodec {
    pub fn new(max_frame: usize) -> Self {
        Self {
            max_frame: max_frame.max(PduHeader::LEN),
        }
    }

    pub fn max_frame(&self) -> usize {
        self.max_frame
    }

    pub fn encode_to_bytes(&mut self, pdu: &Pdu) -> Result<Bytes, CodecError> {
        let mut buf = BytesMut::with_capacity(64);
        encode_frame_with_max(pdu, &mut buf, self.max_frame)?;
        Ok(buf.freeze())
    }

    pub fn decode_from_bytes(&mut self, data: &[u8]) -> Result<Option<Pdu>, CodecError> {
        let mut buf = BytesMut::from(data);
        decode_frame_with_max(&mut buf, self.max_frame)
    }
}

/// Pure, runtime-free SMPP frame decoder using [`DEFAULT_MAX_FRAME`].
pub fn decode_frame(src: &mut BytesMut) -> Result<Option<Pdu>, CodecError> {
    decode_frame_with_max(src, DEFAULT_MAX_FRAME)
}

/// Pure, runtime-free SMPP frame decoder with an explicit maximum frame size.
pub fn decode_frame_with_max(
    src: &mut BytesMut,
    max_frame: usize,
) -> Result<Option<Pdu>, CodecError> {
    if src.len() < 4 {
        return Ok(None);
    }

    // Validate 4-byte command_length prefix BEFORE reserving/allocating anything.
    let cmd_len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
    let cmd_len_usize = cmd_len as usize;
    if cmd_len < PduHeader::LEN as u32 || cmd_len_usize > max_frame {
        return Err(CodecError::InvalidCommandLength {
            length: cmd_len,
            max_frame,
        });
    }

    if src.len() < cmd_len_usize {
        src.reserve(cmd_len_usize - src.len());
        return Ok(None);
    }

    // Zero-copy split of the exact frame.
    let frame = src.split_to(cmd_len_usize).freeze();
    decode_complete_frame(frame).map(Some)
}

/// Pure, runtime-free SMPP frame encoder using [`DEFAULT_MAX_FRAME`].
pub fn encode_frame(pdu: &Pdu, dst: &mut BytesMut) -> Result<(), CodecError> {
    encode_frame_with_max(pdu, dst, DEFAULT_MAX_FRAME)
}

/// Pure, runtime-free SMPP frame encoder with an explicit maximum frame size.
pub fn encode_frame_with_max(
    item: &Pdu,
    dst: &mut BytesMut,
    max_frame: usize,
) -> Result<(), CodecError> {
    let start = dst.len();
    // Reserve 16-byte header; command_length will be patched at the end.
    dst.put_u32(0);
    dst.put_u32(item.header.command_id.as_u32());
    dst.put_u32(item.header.command_status.as_u32());
    dst.put_u32(item.header.sequence_number);

    // Carrier leniency rule #2:
    // Outbound bind_*_resp and submit_sm_resp with status != ESME_ROK write 16-byte header only.
    let no_body_on_error = !item.header.command_status.is_ok()
        && (item.header.command_id.is_bind_response()
            || item.header.command_id == CommandId::SubmitSmResp);

    if !no_body_on_error && let Err(err) = encode_body(item.header.command_id, &item.body, dst) {
        dst.truncate(start);
        return Err(err);
    }

    let total_len = dst.len() - start;
    if total_len > max_frame {
        dst.truncate(start);
        return Err(CodecError::FrameTooLarge {
            len: total_len,
            max_frame,
        });
    }

    let len_bytes = (total_len as u32).to_be_bytes();
    dst[start..start + 4].copy_from_slice(&len_bytes);
    Ok(())
}

#[cfg(feature = "session")]
impl Decoder for SmppCodec {
    type Item = Pdu;
    type Error = CodecError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        decode_frame_with_max(src, self.max_frame)
    }
}

#[cfg(feature = "session")]
impl Encoder<&Pdu> for SmppCodec {
    type Error = CodecError;

    fn encode(&mut self, item: &Pdu, dst: &mut BytesMut) -> Result<(), Self::Error> {
        encode_frame_with_max(item, dst, self.max_frame)
    }
}

#[cfg(feature = "session")]
impl Encoder<Pdu> for SmppCodec {
    type Error = CodecError;

    fn encode(&mut self, item: Pdu, dst: &mut BytesMut) -> Result<(), Self::Error> {
        encode_frame_with_max(&item, dst, self.max_frame)
    }
}

/// Zero-copy cursor over a frozen `Bytes` frame.
struct SliceCursor {
    buf: Bytes,
    pos: usize,
    command_id: CommandId,
}

impl SliceCursor {
    fn new(buf: Bytes, pos: usize, command_id: CommandId) -> Self {
        Self {
            buf,
            pos,
            command_id,
        }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn slice_remaining(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn read_u8(&mut self) -> Result<u8, CodecError> {
        if self.remaining() < 1 {
            return Err(CodecError::TruncatedBody {
                command_id: self.command_id,
                needed: 1,
                remaining: 0,
            });
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, CodecError> {
        if self.remaining() < 2 {
            return Err(CodecError::TruncatedBody {
                command_id: self.command_id,
                needed: 2,
                remaining: self.remaining(),
            });
        }
        let v = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    fn read_u32(&mut self) -> Result<u32, CodecError> {
        if self.remaining() < 4 {
            return Err(CodecError::TruncatedBody {
                command_id: self.command_id,
                needed: 4,
                remaining: self.remaining(),
            });
        }
        let v = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn read_bytes(&mut self, len: usize) -> Result<Bytes, CodecError> {
        if self.remaining() < len {
            return Err(CodecError::TruncatedBody {
                command_id: self.command_id,
                needed: len,
                remaining: self.remaining(),
            });
        }
        let slice = self.buf.slice(self.pos..self.pos + len);
        self.pos += len;
        Ok(slice)
    }

    fn read_cstring(&mut self) -> Result<CompactString, CodecError> {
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
        Ok(s)
    }

    /// Reads optional TLVs until the end of the frame.
    ///
    /// Carrier leniency rule #1: trailing padding bytes (< 4 bytes, or trailing all-zero padding)
    /// are consumed silently up to `command_length`.
    fn read_tlvs(&mut self) -> Result<Vec<Tlv>, CodecError> {
        // Precompute the end of non-zero bytes once (O(N) total) so checking whether
        // all remaining bytes are trailing NUL padding is O(1) per iteration.
        let non_zero_end = self.buf[self.pos..]
            .iter()
            .rposition(|&b| b != 0)
            .map_or(self.pos, |idx| self.pos + idx + 1);
        let mut tlvs = Vec::new();
        while self.remaining() >= 4 {
            // If all remaining bytes are 0x00 (e.g., 4+ bytes of trailing NUL padding), consume them.
            if self.pos >= non_zero_end {
                self.pos = self.buf.len();
                break;
            }
            if tlvs.len() >= MAX_TLVS_PER_PDU {
                return Err(CodecError::TooManyTlvs {
                    max: MAX_TLVS_PER_PDU,
                });
            }
            let tag = self.read_u16()?;
            let len = self.read_u16()? as usize;
            if self.remaining() < len {
                return Err(CodecError::TruncatedTlv {
                    tag,
                    declared: len,
                    remaining: self.remaining(),
                });
            }
            let value = self.read_bytes(len)?;
            tlvs.push(Tlv { tag, value });
        }
        // Consume any 1..=3 trailing padding bytes.
        self.pos = self.buf.len();
        Ok(tlvs)
    }
}

fn decode_complete_frame(frame: Bytes) -> Result<Pdu, CodecError> {
    let command_id =
        CommandId::from_u32(u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]));
    let command_status = CommandStatus::from_u32(u32::from_be_bytes([
        frame[8], frame[9], frame[10], frame[11],
    ]));
    let sequence_number = u32::from_be_bytes([frame[12], frame[13], frame[14], frame[15]]);

    let header = PduHeader::new(command_id, command_status, sequence_number);
    let mut cur = SliceCursor::new(frame, PduHeader::LEN, command_id);

    // Carrier leniency rule #2:
    // Inbound decoder accepts non-OK *_resp both with and without body.
    if command_id.is_response() && !command_status.is_ok() && cur.is_empty() {
        return Ok(Pdu::new(header, PduBody::Empty));
    }

    let body = match command_id {
        CommandId::GenericNack
        | CommandId::Unbind
        | CommandId::UnbindResp
        | CommandId::EnquireLink
        | CommandId::EnquireLinkResp
        | CommandId::CancelSmResp
        | CommandId::ReplaceSmResp => {
            // Rule #1: consume any trailing padding bytes silently.
            PduBody::Empty
        }

        CommandId::BindReceiver | CommandId::BindTransmitter | CommandId::BindTransceiver => {
            let system_id = cur.read_cstring()?;
            let password = cur.read_cstring()?;
            let system_type = cur.read_cstring()?;
            let interface_version = cur.read_u8()?;
            let addr_ton = cur.read_u8()?;
            let addr_npi = cur.read_u8()?;
            let address_range = cur.read_cstring()?;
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
                let system_id = cur.read_cstring()?;
                let tlvs = cur.read_tlvs()?;
                PduBody::BindResp(BindResp { system_id, tlvs })
            }
        }

        CommandId::Outbind => {
            let system_id = cur.read_cstring()?;
            let password = cur.read_cstring()?;
            PduBody::Outbind(Outbind {
                system_id,
                password,
            })
        }

        CommandId::SubmitSm => {
            let service_type = cur.read_cstring()?;
            let source_addr_ton = cur.read_u8()?;
            let source_addr_npi = cur.read_u8()?;
            let source_addr = cur.read_cstring()?;
            let dest_addr_ton = cur.read_u8()?;
            let dest_addr_npi = cur.read_u8()?;
            let destination_addr = cur.read_cstring()?;
            let esm_class = cur.read_u8()?;
            let protocol_id = cur.read_u8()?;
            let priority_flag = cur.read_u8()?;
            let schedule_delivery_time = cur.read_cstring()?;
            let validity_period = cur.read_cstring()?;
            let registered_delivery = cur.read_u8()?;
            let replace_if_present_flag = cur.read_u8()?;
            let data_coding = cur.read_u8()?;
            let sm_default_msg_id = cur.read_u8()?;
            let sm_length = cur.read_u8()? as usize;
            let short_message = cur.read_bytes(sm_length)?;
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
                let message_id = cur.read_cstring()?;
                let tlvs = cur.read_tlvs()?;
                PduBody::SubmitSmResp(SubmitSmResp { message_id, tlvs })
            }
        }

        CommandId::DeliverSm => {
            let service_type = cur.read_cstring()?;
            let source_addr_ton = cur.read_u8()?;
            let source_addr_npi = cur.read_u8()?;
            let source_addr = cur.read_cstring()?;
            let dest_addr_ton = cur.read_u8()?;
            let dest_addr_npi = cur.read_u8()?;
            let destination_addr = cur.read_cstring()?;
            let esm_class = cur.read_u8()?;
            let protocol_id = cur.read_u8()?;
            let priority_flag = cur.read_u8()?;
            let schedule_delivery_time = cur.read_cstring()?;
            let validity_period = cur.read_cstring()?;
            let registered_delivery = cur.read_u8()?;
            let replace_if_present_flag = cur.read_u8()?;
            let data_coding = cur.read_u8()?;
            let sm_default_msg_id = cur.read_u8()?;
            let sm_length = cur.read_u8()? as usize;
            let short_message = cur.read_bytes(sm_length)?;
            // Carrier leniency rule #5: permits optional TLVs on deliver_sm (0x000E, 0x0006, 0x0426, etc.)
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
                let message_id = cur.read_cstring()?;
                let tlvs = cur.read_tlvs()?;
                PduBody::DeliverSmResp(DeliverSmResp { message_id, tlvs })
            }
        }

        CommandId::DataSm => {
            let service_type = cur.read_cstring()?;
            let source_addr_ton = cur.read_u8()?;
            let source_addr_npi = cur.read_u8()?;
            let source_addr = cur.read_cstring()?;
            let dest_addr_ton = cur.read_u8()?;
            let dest_addr_npi = cur.read_u8()?;
            let destination_addr = cur.read_cstring()?;
            let esm_class = cur.read_u8()?;
            let registered_delivery = cur.read_u8()?;
            let data_coding = cur.read_u8()?;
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
                let message_id = cur.read_cstring()?;
                let tlvs = cur.read_tlvs()?;
                PduBody::DataSmResp(DataSmResp { message_id, tlvs })
            }
        }

        CommandId::QuerySm => {
            let message_id = cur.read_cstring()?;
            let source_addr_ton = cur.read_u8()?;
            let source_addr_npi = cur.read_u8()?;
            let source_addr = cur.read_cstring()?;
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
                let message_id = cur.read_cstring()?;
                let final_date = cur.read_cstring()?;
                let message_state = cur.read_u8()?;
                let error_code = cur.read_u8()?;
                PduBody::QuerySmResp(QuerySmResp {
                    message_id,
                    final_date,
                    message_state,
                    error_code,
                })
            }
        }

        CommandId::CancelSm => {
            let service_type = cur.read_cstring()?;
            let message_id = cur.read_cstring()?;
            let source_addr_ton = cur.read_u8()?;
            let source_addr_npi = cur.read_u8()?;
            let source_addr = cur.read_cstring()?;
            let dest_addr_ton = cur.read_u8()?;
            let dest_addr_npi = cur.read_u8()?;
            let destination_addr = cur.read_cstring()?;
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
            let message_id = cur.read_cstring()?;
            let source_addr_ton = cur.read_u8()?;
            let source_addr_npi = cur.read_u8()?;
            let source_addr = cur.read_cstring()?;
            let schedule_delivery_time = cur.read_cstring()?;
            let validity_period = cur.read_cstring()?;
            let registered_delivery = cur.read_u8()?;
            let sm_default_msg_id = cur.read_u8()?;
            let sm_length = cur.read_u8()? as usize;
            let short_message = cur.read_bytes(sm_length)?;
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
            let service_type = cur.read_cstring()?;
            let source_addr_ton = cur.read_u8()?;
            let source_addr_npi = cur.read_u8()?;
            let source_addr = cur.read_cstring()?;
            let num_dests = cur.read_u8()? as usize;
            let mut dest_addresses = Vec::with_capacity(num_dests);
            for _ in 0..num_dests {
                let flag = cur.read_u8()?;
                match flag {
                    1 => {
                        let dest_addr_ton = cur.read_u8()?;
                        let dest_addr_npi = cur.read_u8()?;
                        let destination_addr = cur.read_cstring()?;
                        dest_addresses.push(DestinationAddress::SmeAddress {
                            dest_addr_ton,
                            dest_addr_npi,
                            destination_addr,
                        });
                    }
                    2 => {
                        let dl_name = cur.read_cstring()?;
                        dest_addresses.push(DestinationAddress::DistributionList { dl_name });
                    }
                    other => return Err(CodecError::InvalidDestFlag { flag: other }),
                }
            }
            let esm_class = cur.read_u8()?;
            let protocol_id = cur.read_u8()?;
            let priority_flag = cur.read_u8()?;
            let schedule_delivery_time = cur.read_cstring()?;
            let validity_period = cur.read_cstring()?;
            let registered_delivery = cur.read_u8()?;
            let replace_if_present_flag = cur.read_u8()?;
            let data_coding = cur.read_u8()?;
            let sm_default_msg_id = cur.read_u8()?;
            let sm_length = cur.read_u8()? as usize;
            let short_message = cur.read_bytes(sm_length)?;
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
                let message_id = cur.read_cstring()?;
                let no_unsuccess = cur.read_u8()? as usize;
                let mut unsuccess_smes = Vec::with_capacity(no_unsuccess);
                for _ in 0..no_unsuccess {
                    let dest_addr_ton = cur.read_u8()?;
                    let dest_addr_npi = cur.read_u8()?;
                    let destination_addr = cur.read_cstring()?;
                    let error_status_code = CommandStatus::from_u32(cur.read_u32()?);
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
            let source_addr_ton = cur.read_u8()?;
            let source_addr_npi = cur.read_u8()?;
            let source_addr = cur.read_cstring()?;
            let esme_addr_ton = cur.read_u8()?;
            let esme_addr_npi = cur.read_u8()?;
            let esme_addr = cur.read_cstring()?;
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
            let raw = cur.read_bytes(rem)?;
            PduBody::Raw(raw)
        }
    };

    Ok(Pdu::new(header, body))
}

fn put_cstring(dst: &mut BytesMut, s: &str) -> Result<(), CodecError> {
    if s.as_bytes().contains(&0) {
        return Err(CodecError::EmbeddedNulInCString);
    }
    dst.put_slice(s.as_bytes());
    dst.put_u8(0);
    Ok(())
}

fn put_tlvs(dst: &mut BytesMut, tlvs: &[Tlv]) -> Result<(), CodecError> {
    for tlv in tlvs {
        if tlv.value.len() > u16::MAX as usize {
            return Err(CodecError::TlvTooLong {
                tag: tlv.tag,
                len: tlv.value.len(),
            });
        }
        dst.put_u16(tlv.tag);
        dst.put_u16(tlv.value.len() as u16);
        dst.put_slice(&tlv.value);
    }
    Ok(())
}

fn encode_body(
    command_id: CommandId,
    body: &PduBody,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    match (command_id, body) {
        (
            CommandId::GenericNack
            | CommandId::Unbind
            | CommandId::UnbindResp
            | CommandId::EnquireLink
            | CommandId::EnquireLinkResp
            | CommandId::CancelSmResp
            | CommandId::ReplaceSmResp
            | CommandId::Other(_),
            PduBody::Empty,
        ) => Ok(()),
        (cmd, PduBody::Empty) if cmd.is_response() => Ok(()),
        (CommandId::Other(_), PduBody::Raw(raw)) => {
            dst.put_slice(raw);
            Ok(())
        }
        (
            CommandId::BindReceiver | CommandId::BindTransmitter | CommandId::BindTransceiver,
            PduBody::BindRequest(b),
        ) => {
            put_cstring(dst, &b.system_id)?;
            put_cstring(dst, &b.password)?;
            put_cstring(dst, &b.system_type)?;
            dst.put_u8(b.interface_version);
            dst.put_u8(b.addr_ton);
            dst.put_u8(b.addr_npi);
            put_cstring(dst, &b.address_range)?;
            Ok(())
        }
        (
            CommandId::BindReceiverResp
            | CommandId::BindTransmitterResp
            | CommandId::BindTransceiverResp,
            PduBody::BindResp(b),
        ) => {
            put_cstring(dst, &b.system_id)?;
            put_tlvs(dst, &b.tlvs)
        }
        (CommandId::Outbind, PduBody::Outbind(b)) => {
            put_cstring(dst, &b.system_id)?;
            put_cstring(dst, &b.password)?;
            Ok(())
        }
        (CommandId::SubmitSm, PduBody::SubmitSm(b)) => {
            if b.short_message.len() > MAX_SHORT_MESSAGE_LEN {
                return Err(CodecError::ShortMessageTooLong(b.short_message.len()));
            }
            put_cstring(dst, &b.service_type)?;
            dst.put_u8(b.source_addr_ton);
            dst.put_u8(b.source_addr_npi);
            put_cstring(dst, &b.source_addr)?;
            dst.put_u8(b.dest_addr_ton);
            dst.put_u8(b.dest_addr_npi);
            put_cstring(dst, &b.destination_addr)?;
            dst.put_u8(b.esm_class);
            dst.put_u8(b.protocol_id);
            dst.put_u8(b.priority_flag);
            put_cstring(dst, &b.schedule_delivery_time)?;
            put_cstring(dst, &b.validity_period)?;
            dst.put_u8(b.registered_delivery);
            dst.put_u8(b.replace_if_present_flag);
            dst.put_u8(b.data_coding);
            dst.put_u8(b.sm_default_msg_id);
            dst.put_u8(b.short_message.len() as u8);
            dst.put_slice(&b.short_message);
            put_tlvs(dst, &b.tlvs)
        }
        (CommandId::SubmitSmResp, PduBody::SubmitSmResp(b)) => {
            put_cstring(dst, &b.message_id)?;
            put_tlvs(dst, &b.tlvs)
        }
        (CommandId::DeliverSm, PduBody::DeliverSm(b)) => {
            if b.short_message.len() > MAX_SHORT_MESSAGE_LEN {
                return Err(CodecError::ShortMessageTooLong(b.short_message.len()));
            }
            put_cstring(dst, &b.service_type)?;
            dst.put_u8(b.source_addr_ton);
            dst.put_u8(b.source_addr_npi);
            put_cstring(dst, &b.source_addr)?;
            dst.put_u8(b.dest_addr_ton);
            dst.put_u8(b.dest_addr_npi);
            put_cstring(dst, &b.destination_addr)?;
            dst.put_u8(b.esm_class);
            dst.put_u8(b.protocol_id);
            dst.put_u8(b.priority_flag);
            put_cstring(dst, &b.schedule_delivery_time)?;
            put_cstring(dst, &b.validity_period)?;
            dst.put_u8(b.registered_delivery);
            dst.put_u8(b.replace_if_present_flag);
            dst.put_u8(b.data_coding);
            dst.put_u8(b.sm_default_msg_id);
            dst.put_u8(b.short_message.len() as u8);
            dst.put_slice(&b.short_message);
            put_tlvs(dst, &b.tlvs)
        }
        (CommandId::DeliverSmResp, PduBody::DeliverSmResp(b)) => {
            put_cstring(dst, &b.message_id)?;
            put_tlvs(dst, &b.tlvs)
        }
        (CommandId::DataSm, PduBody::DataSm(b)) => {
            put_cstring(dst, &b.service_type)?;
            dst.put_u8(b.source_addr_ton);
            dst.put_u8(b.source_addr_npi);
            put_cstring(dst, &b.source_addr)?;
            dst.put_u8(b.dest_addr_ton);
            dst.put_u8(b.dest_addr_npi);
            put_cstring(dst, &b.destination_addr)?;
            dst.put_u8(b.esm_class);
            dst.put_u8(b.registered_delivery);
            dst.put_u8(b.data_coding);
            put_tlvs(dst, &b.tlvs)
        }
        (CommandId::DataSmResp, PduBody::DataSmResp(b)) => {
            put_cstring(dst, &b.message_id)?;
            put_tlvs(dst, &b.tlvs)
        }
        (CommandId::QuerySm, PduBody::QuerySm(b)) => {
            put_cstring(dst, &b.message_id)?;
            dst.put_u8(b.source_addr_ton);
            dst.put_u8(b.source_addr_npi);
            put_cstring(dst, &b.source_addr)?;
            Ok(())
        }
        (CommandId::QuerySmResp, PduBody::QuerySmResp(b)) => {
            put_cstring(dst, &b.message_id)?;
            put_cstring(dst, &b.final_date)?;
            dst.put_u8(b.message_state);
            dst.put_u8(b.error_code);
            Ok(())
        }
        (CommandId::CancelSm, PduBody::CancelSm(b)) => {
            put_cstring(dst, &b.service_type)?;
            put_cstring(dst, &b.message_id)?;
            dst.put_u8(b.source_addr_ton);
            dst.put_u8(b.source_addr_npi);
            put_cstring(dst, &b.source_addr)?;
            dst.put_u8(b.dest_addr_ton);
            dst.put_u8(b.dest_addr_npi);
            put_cstring(dst, &b.destination_addr)?;
            Ok(())
        }
        (CommandId::ReplaceSm, PduBody::ReplaceSm(b)) => {
            if b.short_message.len() > MAX_SHORT_MESSAGE_LEN {
                return Err(CodecError::ShortMessageTooLong(b.short_message.len()));
            }
            put_cstring(dst, &b.message_id)?;
            dst.put_u8(b.source_addr_ton);
            dst.put_u8(b.source_addr_npi);
            put_cstring(dst, &b.source_addr)?;
            put_cstring(dst, &b.schedule_delivery_time)?;
            put_cstring(dst, &b.validity_period)?;
            dst.put_u8(b.registered_delivery);
            dst.put_u8(b.sm_default_msg_id);
            dst.put_u8(b.short_message.len() as u8);
            dst.put_slice(&b.short_message);
            Ok(())
        }
        (CommandId::SubmitMulti, PduBody::SubmitMulti(b)) => {
            if b.short_message.len() > MAX_SHORT_MESSAGE_LEN {
                return Err(CodecError::ShortMessageTooLong(b.short_message.len()));
            }
            if b.dest_addresses.len() > MAX_DEST_ADDRESSES {
                return Err(CodecError::TooManyDestinations(b.dest_addresses.len()));
            }
            put_cstring(dst, &b.service_type)?;
            dst.put_u8(b.source_addr_ton);
            dst.put_u8(b.source_addr_npi);
            put_cstring(dst, &b.source_addr)?;
            dst.put_u8(b.dest_addresses.len() as u8);
            for dest in &b.dest_addresses {
                match dest {
                    DestinationAddress::SmeAddress {
                        dest_addr_ton,
                        dest_addr_npi,
                        destination_addr,
                    } => {
                        dst.put_u8(1);
                        dst.put_u8(*dest_addr_ton);
                        dst.put_u8(*dest_addr_npi);
                        put_cstring(dst, destination_addr)?;
                    }
                    DestinationAddress::DistributionList { dl_name } => {
                        dst.put_u8(2);
                        put_cstring(dst, dl_name)?;
                    }
                }
            }
            dst.put_u8(b.esm_class);
            dst.put_u8(b.protocol_id);
            dst.put_u8(b.priority_flag);
            put_cstring(dst, &b.schedule_delivery_time)?;
            put_cstring(dst, &b.validity_period)?;
            dst.put_u8(b.registered_delivery);
            dst.put_u8(b.replace_if_present_flag);
            dst.put_u8(b.data_coding);
            dst.put_u8(b.sm_default_msg_id);
            dst.put_u8(b.short_message.len() as u8);
            dst.put_slice(&b.short_message);
            put_tlvs(dst, &b.tlvs)
        }
        (CommandId::SubmitMultiResp, PduBody::SubmitMultiResp(b)) => {
            if b.unsuccess_smes.len() > MAX_DEST_ADDRESSES {
                return Err(CodecError::TooManyDestinations(b.unsuccess_smes.len()));
            }
            put_cstring(dst, &b.message_id)?;
            dst.put_u8(b.unsuccess_smes.len() as u8);
            for u in &b.unsuccess_smes {
                dst.put_u8(u.dest_addr_ton);
                dst.put_u8(u.dest_addr_npi);
                put_cstring(dst, &u.destination_addr)?;
                dst.put_u32(u.error_status_code.as_u32());
            }
            Ok(())
        }
        (CommandId::AlertNotification, PduBody::AlertNotification(b)) => {
            dst.put_u8(b.source_addr_ton);
            dst.put_u8(b.source_addr_npi);
            put_cstring(dst, &b.source_addr)?;
            dst.put_u8(b.esme_addr_ton);
            dst.put_u8(b.esme_addr_npi);
            put_cstring(dst, &b.esme_addr)?;
            put_tlvs(dst, &b.tlvs)
        }
        _ => Err(CodecError::MismatchedBody { command_id }),
    }
}
