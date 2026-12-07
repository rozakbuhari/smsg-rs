use crate::status::{CommandId, CommandStatus};
use crate::tlv::{NetworkErrorCode, Tlv, find_tlv, tlv_tag};
use bytes::Bytes;
use compact_str::CompactString;

/// 16-byte SMPP PDU header (excluding the 4-byte `command_length` which is computed on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PduHeader {
    pub command_id: CommandId,
    pub command_status: CommandStatus,
    pub sequence_number: u32,
}

impl PduHeader {
    pub const LEN: usize = 16;

    pub const fn new(
        command_id: CommandId,
        command_status: CommandStatus,
        sequence_number: u32,
    ) -> Self {
        Self {
            command_id,
            command_status,
            sequence_number,
        }
    }
}

/// Complete SMPP PDU (header + decoded body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    pub header: PduHeader,
    pub body: PduBody,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PduBody {
    /// Header-only PDU (`generic_nack`, `unbind`, `unbind_resp`, `enquire_link`,
    /// `enquire_link_resp`, `cancel_sm_resp`, `replace_sm_resp`, or non-OK `*_resp` without body).
    Empty,
    BindRequest(BindRequest),
    BindResp(BindResp),
    Outbind(Outbind),
    SubmitSm(Box<SubmitSm>),
    SubmitSmResp(SubmitSmResp),
    DeliverSm(Box<DeliverSm>),
    DeliverSmResp(DeliverSmResp),
    DataSm(Box<DataSm>),
    DataSmResp(DataSmResp),
    QuerySm(QuerySm),
    QuerySmResp(QuerySmResp),
    CancelSm(CancelSm),
    ReplaceSm(Box<ReplaceSm>),
    SubmitMulti(Box<SubmitMulti>),
    SubmitMultiResp(SubmitMultiResp),
    AlertNotification(AlertNotification),
    /// Preserves unknown `CommandId::Other(u32)` bodies losslessly.
    Raw(Bytes),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindRequest {
    pub system_id: CompactString,
    pub password: CompactString,
    pub system_type: CompactString,
    pub interface_version: u8,
    pub addr_ton: u8,
    pub addr_npi: u8,
    pub address_range: CompactString,
}

impl Default for BindRequest {
    fn default() -> Self {
        Self {
            system_id: CompactString::default(),
            password: CompactString::default(),
            system_type: CompactString::default(),
            interface_version: 0x34,
            addr_ton: 0,
            addr_npi: 0,
            address_range: CompactString::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BindResp {
    pub system_id: CompactString,
    pub tlvs: Vec<Tlv>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outbind {
    pub system_id: CompactString,
    pub password: CompactString,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitSm {
    pub service_type: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub source_addr: CompactString,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub destination_addr: CompactString,
    pub esm_class: u8,
    pub protocol_id: u8,
    pub priority_flag: u8,
    pub schedule_delivery_time: CompactString,
    pub validity_period: CompactString,
    pub registered_delivery: u8,
    pub replace_if_present_flag: u8,
    pub data_coding: u8,
    pub sm_default_msg_id: u8,
    pub short_message: Bytes,
    pub tlvs: Vec<Tlv>,
}

impl SubmitSm {
    /// Returns `short_message` when non-empty, otherwise falls back to `message_payload` TLV (`0x0424`).
    pub fn effective_message_bytes(&self) -> &[u8] {
        if !self.short_message.is_empty() {
            &self.short_message
        } else if let Some(tlv) = find_tlv(&self.tlvs, tlv_tag::MESSAGE_PAYLOAD) {
            &tlv.value
        } else {
            &[]
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitSmResp {
    pub message_id: CompactString,
    pub tlvs: Vec<Tlv>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeliverSm {
    pub service_type: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub source_addr: CompactString,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub destination_addr: CompactString,
    pub esm_class: u8,
    pub protocol_id: u8,
    pub priority_flag: u8,
    pub schedule_delivery_time: CompactString,
    pub validity_period: CompactString,
    pub registered_delivery: u8,
    pub replace_if_present_flag: u8,
    pub data_coding: u8,
    pub sm_default_msg_id: u8,
    pub short_message: Bytes,
    pub tlvs: Vec<Tlv>,
}

impl DeliverSm {
    /// Returns `short_message` when non-empty, otherwise falls back to `message_payload` TLV (`0x0424`).
    pub fn effective_message_bytes(&self) -> &[u8] {
        if !self.short_message.is_empty() {
            &self.short_message
        } else if let Some(tlv) = find_tlv(&self.tlvs, tlv_tag::MESSAGE_PAYLOAD) {
            &tlv.value
        } else {
            &[]
        }
    }

    /// Returns true if `esm_class` indicates an SMSC Delivery Receipt (`0x04`)
    /// or an Intermediate Delivery Notification (`esm_class & 0x3C == 0x20`).
    pub fn is_delivery_receipt(&self) -> bool {
        (self.esm_class & 0x04) != 0 || self.is_intermediate_notification()
    }

    /// Returns true if `esm_class` indicates an Intermediate Delivery Notification (`0x20`).
    pub fn is_intermediate_notification(&self) -> bool {
        (self.esm_class & 0x3C) == 0x20
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeliverSmResp {
    pub message_id: CompactString,
    pub tlvs: Vec<Tlv>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataSm {
    pub service_type: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub source_addr: CompactString,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub destination_addr: CompactString,
    pub esm_class: u8,
    pub registered_delivery: u8,
    pub data_coding: u8,
    pub tlvs: Vec<Tlv>,
}

impl DataSm {
    pub fn effective_message_bytes(&self) -> &[u8] {
        find_tlv(&self.tlvs, tlv_tag::MESSAGE_PAYLOAD)
            .map(|t| t.value.as_ref())
            .unwrap_or(&[])
    }

    /// Returns true if `esm_class` indicates an SMSC Delivery Receipt (`0x04`)
    /// or an Intermediate Delivery Notification (`esm_class & 0x3C == 0x20`).
    pub fn is_delivery_receipt(&self) -> bool {
        (self.esm_class & 0x04) != 0 || self.is_intermediate_notification()
    }

    /// Returns true if `esm_class` indicates an Intermediate Delivery Notification (`0x20`).
    pub fn is_intermediate_notification(&self) -> bool {
        (self.esm_class & 0x3C) == 0x20
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataSmResp {
    pub message_id: CompactString,
    pub tlvs: Vec<Tlv>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuerySm {
    pub message_id: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub source_addr: CompactString,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuerySmResp {
    pub message_id: CompactString,
    pub final_date: CompactString,
    pub message_state: u8,
    pub error_code: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CancelSm {
    pub service_type: CompactString,
    pub message_id: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub source_addr: CompactString,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub destination_addr: CompactString,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplaceSm {
    pub message_id: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub source_addr: CompactString,
    pub schedule_delivery_time: CompactString,
    pub validity_period: CompactString,
    pub registered_delivery: u8,
    pub sm_default_msg_id: u8,
    pub short_message: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationAddress {
    SmeAddress {
        dest_addr_ton: u8,
        dest_addr_npi: u8,
        destination_addr: CompactString,
    },
    DistributionList {
        dl_name: CompactString,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitMulti {
    pub service_type: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub source_addr: CompactString,
    pub dest_addresses: Vec<DestinationAddress>,
    pub esm_class: u8,
    pub protocol_id: u8,
    pub priority_flag: u8,
    pub schedule_delivery_time: CompactString,
    pub validity_period: CompactString,
    pub registered_delivery: u8,
    pub replace_if_present_flag: u8,
    pub data_coding: u8,
    pub sm_default_msg_id: u8,
    pub short_message: Bytes,
    pub tlvs: Vec<Tlv>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsuccessSme {
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub destination_addr: CompactString,
    pub error_status_code: CommandStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitMultiResp {
    pub message_id: CompactString,
    pub unsuccess_smes: Vec<UnsuccessSme>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlertNotification {
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub source_addr: CompactString,
    pub esme_addr_ton: u8,
    pub esme_addr_npi: u8,
    pub esme_addr: CompactString,
    pub tlvs: Vec<Tlv>,
}

impl Pdu {
    pub fn new(header: PduHeader, body: PduBody) -> Self {
        Self { header, body }
    }

    pub fn command_id(&self) -> CommandId {
        self.header.command_id
    }

    pub fn command_status(&self) -> CommandStatus {
        self.header.command_status
    }

    pub fn sequence_number(&self) -> u32 {
        self.header.sequence_number
    }

    /// True if this is a session-level `generic_nack` (`sequence_number == 0`).
    pub fn is_session_level_nack(&self) -> bool {
        self.header.command_id == CommandId::GenericNack && self.header.sequence_number == 0
    }

    /// True if this is a PDU-specific `generic_nack` (`sequence_number > 0`).
    pub fn is_sequence_nack(&self) -> bool {
        self.header.command_id == CommandId::GenericNack && self.header.sequence_number > 0
    }

    pub fn generic_nack(status: CommandStatus, sequence_number: u32) -> Self {
        Self {
            header: PduHeader::new(CommandId::GenericNack, status, sequence_number),
            body: PduBody::Empty,
        }
    }

    pub fn bind_request(command_id: CommandId, sequence_number: u32, req: BindRequest) -> Self {
        Self {
            header: PduHeader::new(command_id, CommandStatus::EsmeRok, sequence_number),
            body: PduBody::BindRequest(req),
        }
    }

    pub fn bind_resp(
        command_id: CommandId,
        status: CommandStatus,
        sequence_number: u32,
        system_id: impl Into<CompactString>,
    ) -> Self {
        let body = if status.is_ok() {
            PduBody::BindResp(BindResp {
                system_id: system_id.into(),
                tlvs: Vec::new(),
            })
        } else {
            PduBody::Empty
        };
        Self {
            header: PduHeader::new(command_id, status, sequence_number),
            body,
        }
    }

    pub fn outbind(sequence_number: u32, outbind: Outbind) -> Self {
        Self {
            header: PduHeader::new(CommandId::Outbind, CommandStatus::EsmeRok, sequence_number),
            body: PduBody::Outbind(outbind),
        }
    }

    pub fn unbind(sequence_number: u32) -> Self {
        Self {
            header: PduHeader::new(CommandId::Unbind, CommandStatus::EsmeRok, sequence_number),
            body: PduBody::Empty,
        }
    }

    pub fn unbind_resp(status: CommandStatus, sequence_number: u32) -> Self {
        Self {
            header: PduHeader::new(CommandId::UnbindResp, status, sequence_number),
            body: PduBody::Empty,
        }
    }

    pub fn enquire_link(sequence_number: u32) -> Self {
        Self {
            header: PduHeader::new(
                CommandId::EnquireLink,
                CommandStatus::EsmeRok,
                sequence_number,
            ),
            body: PduBody::Empty,
        }
    }

    pub fn enquire_link_resp(status: CommandStatus, sequence_number: u32) -> Self {
        Self {
            header: PduHeader::new(CommandId::EnquireLinkResp, status, sequence_number),
            body: PduBody::Empty,
        }
    }

    pub fn submit_sm(sequence_number: u32, submit: SubmitSm) -> Self {
        Self {
            header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, sequence_number),
            body: PduBody::SubmitSm(Box::new(submit)),
        }
    }

    pub fn submit_sm_resp(
        status: CommandStatus,
        sequence_number: u32,
        message_id: impl Into<CompactString>,
    ) -> Self {
        let body = if status.is_ok() {
            PduBody::SubmitSmResp(SubmitSmResp {
                message_id: message_id.into(),
                tlvs: Vec::new(),
            })
        } else {
            PduBody::Empty
        };
        Self {
            header: PduHeader::new(CommandId::SubmitSmResp, status, sequence_number),
            body,
        }
    }

    pub fn deliver_sm(sequence_number: u32, deliver: DeliverSm) -> Self {
        Self {
            header: PduHeader::new(
                CommandId::DeliverSm,
                CommandStatus::EsmeRok,
                sequence_number,
            ),
            body: PduBody::DeliverSm(Box::new(deliver)),
        }
    }

    pub fn deliver_sm_resp(
        status: CommandStatus,
        sequence_number: u32,
        message_id: impl Into<CompactString>,
    ) -> Self {
        Self {
            header: PduHeader::new(CommandId::DeliverSmResp, status, sequence_number),
            body: PduBody::DeliverSmResp(DeliverSmResp {
                message_id: message_id.into(),
                tlvs: Vec::new(),
            }),
        }
    }

    pub fn data_sm(sequence_number: u32, data: DataSm) -> Self {
        Self {
            header: PduHeader::new(CommandId::DataSm, CommandStatus::EsmeRok, sequence_number),
            body: PduBody::DataSm(Box::new(data)),
        }
    }

    pub fn data_sm_resp(
        status: CommandStatus,
        sequence_number: u32,
        message_id: impl Into<CompactString>,
    ) -> Self {
        Self {
            header: PduHeader::new(CommandId::DataSmResp, status, sequence_number),
            body: PduBody::DataSmResp(DataSmResp {
                message_id: message_id.into(),
                tlvs: Vec::new(),
            }),
        }
    }

    pub fn tlvs(&self) -> &[Tlv] {
        match &self.body {
            PduBody::BindResp(b) => &b.tlvs,
            PduBody::SubmitSm(b) => &b.tlvs,
            PduBody::SubmitSmResp(b) => &b.tlvs,
            PduBody::DeliverSm(b) => &b.tlvs,
            PduBody::DeliverSmResp(b) => &b.tlvs,
            PduBody::DataSm(b) => &b.tlvs,
            PduBody::DataSmResp(b) => &b.tlvs,
            PduBody::SubmitMulti(b) => &b.tlvs,
            PduBody::AlertNotification(b) => &b.tlvs,
            _ => &[],
        }
    }

    pub fn tlvs_mut(&mut self) -> Option<&mut Vec<Tlv>> {
        match &mut self.body {
            PduBody::BindResp(b) => Some(&mut b.tlvs),
            PduBody::SubmitSm(b) => Some(&mut b.tlvs),
            PduBody::SubmitSmResp(b) => Some(&mut b.tlvs),
            PduBody::DeliverSm(b) => Some(&mut b.tlvs),
            PduBody::DeliverSmResp(b) => Some(&mut b.tlvs),
            PduBody::DataSm(b) => Some(&mut b.tlvs),
            PduBody::DataSmResp(b) => Some(&mut b.tlvs),
            PduBody::SubmitMulti(b) => Some(&mut b.tlvs),
            PduBody::AlertNotification(b) => Some(&mut b.tlvs),
            _ => None,
        }
    }

    pub fn find_tlv(&self, tag: u16) -> Option<&Tlv> {
        find_tlv(self.tlvs(), tag)
    }

    /// Returns `short_message` if non-empty, else falls back to `message_payload` TLV (`0x0424`).
    pub fn effective_message_bytes(&self) -> Option<&[u8]> {
        match &self.body {
            PduBody::SubmitSm(b) => Some(b.effective_message_bytes()),
            PduBody::DeliverSm(b) => Some(b.effective_message_bytes()),
            PduBody::DataSm(b) => Some(b.effective_message_bytes()),
            PduBody::ReplaceSm(b) => Some(&b.short_message),
            PduBody::SubmitMulti(b) => {
                if !b.short_message.is_empty() {
                    Some(&b.short_message)
                } else {
                    find_tlv(&b.tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.as_ref())
                }
            }
            _ => None,
        }
    }

    pub fn congestion_state(&self) -> Option<u8> {
        self.find_tlv(tlv_tag::CONGESTION_STATE)
            .and_then(Tlv::as_u8)
    }

    pub fn network_error_code(&self) -> Option<NetworkErrorCode> {
        self.find_tlv(tlv_tag::NETWORK_ERROR_CODE)
            .and_then(NetworkErrorCode::from_tlv)
    }

    pub fn receipted_message_id(&self) -> Option<String> {
        self.find_tlv(tlv_tag::RECEIPTED_MESSAGE_ID)
            .map(Tlv::as_c_str_lossy)
    }

    pub fn message_state(&self) -> Option<u8> {
        self.find_tlv(tlv_tag::MESSAGE_STATE).and_then(Tlv::as_u8)
    }
}
