use crate::connector::CustomTlv;
use crate::ids::{Cid, Gid, Uid};
use bitflags::bitflags;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

bitflags! {
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct PduParamLocks: u16 {
        const PROTOCOL_ID            = 1 << 0;
        const REPLACE_IF_PRESENT     = 1 << 1;
        const DEST_ADDR_TON          = 1 << 2;
        const DEST_ADDR_NPI          = 1 << 3;
        const SOURCE_ADDR_TON        = 1 << 4;
        const SOURCE_ADDR_NPI        = 1 << 5;
        const SERVICE_TYPE           = 1 << 6;
        const SM_DEFAULT_MSG_ID      = 1 << 7;
        const PRIORITY_FLAG          = 1 << 8;
        const SCHEDULE_DELIVERY_TIME = 1 << 9;
        const VALIDITY_PERIOD        = 1 << 10;
        const SOURCE_ADDR            = 1 << 11;
        const DESTINATION_ADDR       = 1 << 12;
    }
}

impl PduParamLocks {
    pub fn from_param_name(name: &str) -> Option<Self> {
        match name {
            "protocol_id" => Some(Self::PROTOCOL_ID),
            "replace_if_present_flag" => Some(Self::REPLACE_IF_PRESENT),
            "dest_addr_ton" => Some(Self::DEST_ADDR_TON),
            "dest_addr_npi" => Some(Self::DEST_ADDR_NPI),
            "source_addr_ton" => Some(Self::SOURCE_ADDR_TON),
            "source_addr_npi" => Some(Self::SOURCE_ADDR_NPI),
            "service_type" => Some(Self::SERVICE_TYPE),
            "sm_default_msg_id" => Some(Self::SM_DEFAULT_MSG_ID),
            "priority_flag" => Some(Self::PRIORITY_FLAG),
            "schedule_delivery_time" => Some(Self::SCHEDULE_DELIVERY_TIME),
            "validity_period" => Some(Self::VALIDITY_PERIOD),
            "source_addr" => Some(Self::SOURCE_ADDR),
            "destination_addr" => Some(Self::DESTINATION_ADDR),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DlrLevel {
    SmscOnly = 1,
    TerminalOnly = 2,
    All = 3,
}

impl DlrLevel {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::SmscOnly),
            2 => Some(Self::TerminalOnly),
            3 => Some(Self::All),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutableMt {
    pub uid: Uid,
    pub gid: Gid,
    pub username: CompactString,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub short_message: Bytes,
    pub data_coding: u8,
    pub esm_class: u8,
    pub priority_flag: u8,
    pub registered_delivery: u8,
    pub validity_period: Option<CompactString>,
    pub schedule_delivery_time: Option<CompactString>,
    pub protocol_id: u8,
    pub replace_if_present_flag: u8,
    pub sm_default_msg_id: u8,
    pub service_type: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub tags: SmallVec<[CompactString; 4]>,
    pub custom_tlvs: SmallVec<[CustomTlv; 4]>,
    pub locks: PduParamLocks,
    pub datetime: DateTime<Utc>,
}

impl RoutableMt {
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t.as_str() == tag)
    }

    pub fn add_tag(&mut self, tag: impl Into<CompactString>) {
        let t = tag.into();
        if !self.has_tag(t.as_str()) {
            self.tags.push(t);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutableMo {
    pub cid: Cid,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub short_message: Bytes,
    pub data_coding: u8,
    pub esm_class: u8,
    pub priority_flag: u8,
    pub validity_period: Option<CompactString>,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub tags: SmallVec<[CompactString; 4]>,
    pub custom_tlvs: SmallVec<[CustomTlv; 4]>,
    pub datetime: DateTime<Utc>,
}

impl RoutableMo {
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t.as_str() == tag)
    }

    pub fn add_tag(&mut self, tag: impl Into<CompactString>) {
        let t = tag.into();
        if !self.has_tag(t.as_str()) {
            self.tags.push(t);
        }
    }
}
