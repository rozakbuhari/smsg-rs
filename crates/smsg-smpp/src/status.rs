use std::fmt;

/// SMPP v3.4/v5.0 Command IDs.
///
/// Unknown command IDs are preserved losslessly via [`CommandId::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandId {
    GenericNack,
    BindReceiver,
    BindReceiverResp,
    BindTransmitter,
    BindTransmitterResp,
    QuerySm,
    QuerySmResp,
    SubmitSm,
    SubmitSmResp,
    DeliverSm,
    DeliverSmResp,
    Unbind,
    UnbindResp,
    ReplaceSm,
    ReplaceSmResp,
    CancelSm,
    CancelSmResp,
    BindTransceiver,
    BindTransceiverResp,
    Outbind,
    EnquireLink,
    EnquireLinkResp,
    SubmitMulti,
    SubmitMultiResp,
    AlertNotification,
    DataSm,
    DataSmResp,
    Other(u32),
}

impl CommandId {
    pub const GENERIC_NACK: u32 = 0x8000_0000;
    pub const BIND_RECEIVER: u32 = 0x0000_0001;
    pub const BIND_RECEIVER_RESP: u32 = 0x8000_0001;
    pub const BIND_TRANSMITTER: u32 = 0x0000_0002;
    pub const BIND_TRANSMITTER_RESP: u32 = 0x8000_0002;
    pub const QUERY_SM: u32 = 0x0000_0003;
    pub const QUERY_SM_RESP: u32 = 0x8000_0003;
    pub const SUBMIT_SM: u32 = 0x0000_0004;
    pub const SUBMIT_SM_RESP: u32 = 0x8000_0004;
    pub const DELIVER_SM: u32 = 0x0000_0005;
    pub const DELIVER_SM_RESP: u32 = 0x8000_0005;
    pub const UNBIND: u32 = 0x0000_0006;
    pub const UNBIND_RESP: u32 = 0x8000_0006;
    pub const REPLACE_SM: u32 = 0x0000_0007;
    pub const REPLACE_SM_RESP: u32 = 0x8000_0007;
    pub const CANCEL_SM: u32 = 0x0000_0008;
    pub const CANCEL_SM_RESP: u32 = 0x8000_0008;
    pub const BIND_TRANSCEIVER: u32 = 0x0000_0009;
    pub const BIND_TRANSCEIVER_RESP: u32 = 0x8000_0009;
    pub const OUTBIND: u32 = 0x0000_000B;
    pub const ENQUIRE_LINK: u32 = 0x0000_0015;
    pub const ENQUIRE_LINK_RESP: u32 = 0x8000_0015;
    pub const SUBMIT_MULTI: u32 = 0x0000_0021;
    pub const SUBMIT_MULTI_RESP: u32 = 0x8000_0021;
    pub const ALERT_NOTIFICATION: u32 = 0x0000_0102;
    pub const DATA_SM: u32 = 0x0000_0103;
    pub const DATA_SM_RESP: u32 = 0x8000_0103;

    pub const fn from_u32(v: u32) -> Self {
        match v {
            Self::GENERIC_NACK => Self::GenericNack,
            Self::BIND_RECEIVER => Self::BindReceiver,
            Self::BIND_RECEIVER_RESP => Self::BindReceiverResp,
            Self::BIND_TRANSMITTER => Self::BindTransmitter,
            Self::BIND_TRANSMITTER_RESP => Self::BindTransmitterResp,
            Self::QUERY_SM => Self::QuerySm,
            Self::QUERY_SM_RESP => Self::QuerySmResp,
            Self::SUBMIT_SM => Self::SubmitSm,
            Self::SUBMIT_SM_RESP => Self::SubmitSmResp,
            Self::DELIVER_SM => Self::DeliverSm,
            Self::DELIVER_SM_RESP => Self::DeliverSmResp,
            Self::UNBIND => Self::Unbind,
            Self::UNBIND_RESP => Self::UnbindResp,
            Self::REPLACE_SM => Self::ReplaceSm,
            Self::REPLACE_SM_RESP => Self::ReplaceSmResp,
            Self::CANCEL_SM => Self::CancelSm,
            Self::CANCEL_SM_RESP => Self::CancelSmResp,
            Self::BIND_TRANSCEIVER => Self::BindTransceiver,
            Self::BIND_TRANSCEIVER_RESP => Self::BindTransceiverResp,
            Self::OUTBIND => Self::Outbind,
            Self::ENQUIRE_LINK => Self::EnquireLink,
            Self::ENQUIRE_LINK_RESP => Self::EnquireLinkResp,
            Self::SUBMIT_MULTI => Self::SubmitMulti,
            Self::SUBMIT_MULTI_RESP => Self::SubmitMultiResp,
            Self::ALERT_NOTIFICATION => Self::AlertNotification,
            Self::DATA_SM => Self::DataSm,
            Self::DATA_SM_RESP => Self::DataSmResp,
            other => Self::Other(other),
        }
    }

    pub const fn as_u32(self) -> u32 {
        match self {
            Self::GenericNack => Self::GENERIC_NACK,
            Self::BindReceiver => Self::BIND_RECEIVER,
            Self::BindReceiverResp => Self::BIND_RECEIVER_RESP,
            Self::BindTransmitter => Self::BIND_TRANSMITTER,
            Self::BindTransmitterResp => Self::BIND_TRANSMITTER_RESP,
            Self::QuerySm => Self::QUERY_SM,
            Self::QuerySmResp => Self::QUERY_SM_RESP,
            Self::SubmitSm => Self::SUBMIT_SM,
            Self::SubmitSmResp => Self::SUBMIT_SM_RESP,
            Self::DeliverSm => Self::DELIVER_SM,
            Self::DeliverSmResp => Self::DELIVER_SM_RESP,
            Self::Unbind => Self::UNBIND,
            Self::UnbindResp => Self::UNBIND_RESP,
            Self::ReplaceSm => Self::REPLACE_SM,
            Self::ReplaceSmResp => Self::REPLACE_SM_RESP,
            Self::CancelSm => Self::CANCEL_SM,
            Self::CancelSmResp => Self::CANCEL_SM_RESP,
            Self::BindTransceiver => Self::BIND_TRANSCEIVER,
            Self::BindTransceiverResp => Self::BIND_TRANSCEIVER_RESP,
            Self::Outbind => Self::OUTBIND,
            Self::EnquireLink => Self::ENQUIRE_LINK,
            Self::EnquireLinkResp => Self::ENQUIRE_LINK_RESP,
            Self::SubmitMulti => Self::SUBMIT_MULTI,
            Self::SubmitMultiResp => Self::SUBMIT_MULTI_RESP,
            Self::AlertNotification => Self::ALERT_NOTIFICATION,
            Self::DataSm => Self::DATA_SM,
            Self::DataSmResp => Self::DATA_SM_RESP,
            Self::Other(v) => v,
        }
    }

    pub const fn is_response(self) -> bool {
        (self.as_u32() & 0x8000_0000) != 0
    }

    pub const fn is_bind_request(self) -> bool {
        matches!(
            self,
            Self::BindReceiver | Self::BindTransmitter | Self::BindTransceiver
        )
    }

    pub const fn is_bind_response(self) -> bool {
        matches!(
            self,
            Self::BindReceiverResp | Self::BindTransmitterResp | Self::BindTransceiverResp
        )
    }

    pub const fn response_id(self) -> Option<Self> {
        match self {
            Self::BindReceiver => Some(Self::BindReceiverResp),
            Self::BindTransmitter => Some(Self::BindTransmitterResp),
            Self::BindTransceiver => Some(Self::BindTransceiverResp),
            Self::QuerySm => Some(Self::QuerySmResp),
            Self::SubmitSm => Some(Self::SubmitSmResp),
            Self::DeliverSm => Some(Self::DeliverSmResp),
            Self::Unbind => Some(Self::UnbindResp),
            Self::ReplaceSm => Some(Self::ReplaceSmResp),
            Self::CancelSm => Some(Self::CancelSmResp),
            Self::EnquireLink => Some(Self::EnquireLinkResp),
            Self::SubmitMulti => Some(Self::SubmitMultiResp),
            Self::DataSm => Some(Self::DataSmResp),
            _ => None,
        }
    }
}

impl From<u32> for CommandId {
    fn from(v: u32) -> Self {
        Self::from_u32(v)
    }
}

impl From<CommandId> for u32 {
    fn from(id: CommandId) -> Self {
        id.as_u32()
    }
}

impl fmt::Display for CommandId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericNack => f.write_str("generic_nack"),
            Self::BindReceiver => f.write_str("bind_receiver"),
            Self::BindReceiverResp => f.write_str("bind_receiver_resp"),
            Self::BindTransmitter => f.write_str("bind_transmitter"),
            Self::BindTransmitterResp => f.write_str("bind_transmitter_resp"),
            Self::QuerySm => f.write_str("query_sm"),
            Self::QuerySmResp => f.write_str("query_sm_resp"),
            Self::SubmitSm => f.write_str("submit_sm"),
            Self::SubmitSmResp => f.write_str("submit_sm_resp"),
            Self::DeliverSm => f.write_str("deliver_sm"),
            Self::DeliverSmResp => f.write_str("deliver_sm_resp"),
            Self::Unbind => f.write_str("unbind"),
            Self::UnbindResp => f.write_str("unbind_resp"),
            Self::ReplaceSm => f.write_str("replace_sm"),
            Self::ReplaceSmResp => f.write_str("replace_sm_resp"),
            Self::CancelSm => f.write_str("cancel_sm"),
            Self::CancelSmResp => f.write_str("cancel_sm_resp"),
            Self::BindTransceiver => f.write_str("bind_transceiver"),
            Self::BindTransceiverResp => f.write_str("bind_transceiver_resp"),
            Self::Outbind => f.write_str("outbind"),
            Self::EnquireLink => f.write_str("enquire_link"),
            Self::EnquireLinkResp => f.write_str("enquire_link_resp"),
            Self::SubmitMulti => f.write_str("submit_multi"),
            Self::SubmitMultiResp => f.write_str("submit_multi_resp"),
            Self::AlertNotification => f.write_str("alert_notification"),
            Self::DataSm => f.write_str("data_sm"),
            Self::DataSmResp => f.write_str("data_sm_resp"),
            Self::Other(v) => write!(f, "other(0x{v:08x})"),
        }
    }
}

/// SMPP v3.4/v5.0 Command Status codes (`ESME_*`).
///
/// Unknown vendor/carrier status codes are preserved losslessly via [`CommandStatus::Other`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandStatus {
    #[default]
    EsmeRok,
    EsmeRinvmsglen,
    EsmeRinvcmdlen,
    EsmeRinvcmdid,
    EsmeRinvbndsts,
    EsmeRalybnd,
    EsmeRinvprtflg,
    EsmeRinvregdlvflg,
    EsmeRsyserr,
    EsmeRinvsrcadr,
    EsmeRinvdstadr,
    EsmeRinvmsgid,
    EsmeRbindfail,
    EsmeRinvpaswd,
    EsmeRinvsysid,
    EsmeRcancelfail,
    EsmeRreplacefail,
    EsmeRmsgqful,
    EsmeRinvsertyp,
    EsmeRinvnumdests,
    EsmeRinvdlname,
    EsmeRinvdestflag,
    EsmeRinvsubrep,
    EsmeRinvesmclass,
    EsmeRcntsubdl,
    EsmeRsubmitfail,
    EsmeRinvsrcton,
    EsmeRinvsrcnpi,
    EsmeRinvdstton,
    EsmeRinvdstnpi,
    EsmeRinvsystyp,
    EsmeRinvrepflag,
    EsmeRinvnummsgs,
    EsmeRthrottled,
    EsmeRinvsched,
    EsmeRinvexpiry,
    EsmeRinvdftmsgid,
    EsmeRxTAppn,
    EsmeRxPAppn,
    EsmeRxRAppn,
    EsmeRqueryfail,
    EsmeRinvoptparstream,
    EsmeRoptparnotallwd,
    EsmeRinvparlen,
    EsmeRmissingoptparam,
    EsmeRinvoptparamval,
    EsmeRdeliveryfailure,
    EsmeRunknownerr,
    Other(u32),
}

impl CommandStatus {
    pub const ESME_ROK: u32 = 0x0000_0000;
    pub const ESME_RINVMSGLEN: u32 = 0x0000_0001;
    pub const ESME_RINVCMDLEN: u32 = 0x0000_0002;
    pub const ESME_RINVCMDID: u32 = 0x0000_0003;
    pub const ESME_RINVBNDSTS: u32 = 0x0000_0004;
    pub const ESME_RALYBND: u32 = 0x0000_0005;
    pub const ESME_RINVPRTFLG: u32 = 0x0000_0006;
    pub const ESME_RINVREGDLVFLG: u32 = 0x0000_0007;
    pub const ESME_RSYSERR: u32 = 0x0000_0008;
    pub const ESME_RINVSRCADR: u32 = 0x0000_000A;
    pub const ESME_RINVDSTADR: u32 = 0x0000_000B;
    pub const ESME_RINVMSGID: u32 = 0x0000_000C;
    pub const ESME_RBINDFAIL: u32 = 0x0000_000D;
    pub const ESME_RINVPASWD: u32 = 0x0000_000E;
    pub const ESME_RINVSYSID: u32 = 0x0000_000F;
    pub const ESME_RCANCELFAIL: u32 = 0x0000_0011;
    pub const ESME_RREPLACEFAIL: u32 = 0x0000_0013;
    pub const ESME_RMSGQFUL: u32 = 0x0000_0014;
    pub const ESME_RINVSERTYP: u32 = 0x0000_0015;
    pub const ESME_RINVNUMDESTS: u32 = 0x0000_0033;
    pub const ESME_RINVDLNAME: u32 = 0x0000_0034;
    pub const ESME_RINVDESTFLAG: u32 = 0x0000_0040;
    pub const ESME_RINVSUBREP: u32 = 0x0000_0042;
    pub const ESME_RINVESMCLASS: u32 = 0x0000_0043;
    pub const ESME_RCNTSUBDL: u32 = 0x0000_0044;
    pub const ESME_RSUBMITFAIL: u32 = 0x0000_0045;
    pub const ESME_RINVSRCTON: u32 = 0x0000_0048;
    pub const ESME_RINVSRCNPI: u32 = 0x0000_0049;
    pub const ESME_RINVDSTTON: u32 = 0x0000_0050;
    pub const ESME_RINVDSTNPI: u32 = 0x0000_0051;
    pub const ESME_RINVSYSTYP: u32 = 0x0000_0053;
    pub const ESME_RINVREPFLAG: u32 = 0x0000_0054;
    pub const ESME_RINVNUMMSGS: u32 = 0x0000_0055;
    pub const ESME_RTHROTTLED: u32 = 0x0000_0058;
    pub const ESME_RINVSCHED: u32 = 0x0000_0061;
    pub const ESME_RINVEXPIRY: u32 = 0x0000_0062;
    pub const ESME_RINVDFTMSGID: u32 = 0x0000_0063;
    pub const ESME_RX_T_APPN: u32 = 0x0000_0064;
    pub const ESME_RX_P_APPN: u32 = 0x0000_0065;
    pub const ESME_RX_R_APPN: u32 = 0x0000_0066;
    pub const ESME_RQUERYFAIL: u32 = 0x0000_0067;
    pub const ESME_RINVOPTPARSTREAM: u32 = 0x0000_00C0;
    pub const ESME_ROPTPARNOTALLWD: u32 = 0x0000_00C1;
    pub const ESME_RINVPARLEN: u32 = 0x0000_00C2;
    pub const ESME_RMISSINGOPTPARAM: u32 = 0x0000_00C3;
    pub const ESME_RINVOPTPARAMVAL: u32 = 0x0000_00C4;
    pub const ESME_RDELIVERYFAILURE: u32 = 0x0000_00FE;
    pub const ESME_RUNKNOWNERR: u32 = 0x0000_00FF;

    pub const fn from_u32(v: u32) -> Self {
        match v {
            Self::ESME_ROK => Self::EsmeRok,
            Self::ESME_RINVMSGLEN => Self::EsmeRinvmsglen,
            Self::ESME_RINVCMDLEN => Self::EsmeRinvcmdlen,
            Self::ESME_RINVCMDID => Self::EsmeRinvcmdid,
            Self::ESME_RINVBNDSTS => Self::EsmeRinvbndsts,
            Self::ESME_RALYBND => Self::EsmeRalybnd,
            Self::ESME_RINVPRTFLG => Self::EsmeRinvprtflg,
            Self::ESME_RINVREGDLVFLG => Self::EsmeRinvregdlvflg,
            Self::ESME_RSYSERR => Self::EsmeRsyserr,
            Self::ESME_RINVSRCADR => Self::EsmeRinvsrcadr,
            Self::ESME_RINVDSTADR => Self::EsmeRinvdstadr,
            Self::ESME_RINVMSGID => Self::EsmeRinvmsgid,
            Self::ESME_RBINDFAIL => Self::EsmeRbindfail,
            Self::ESME_RINVPASWD => Self::EsmeRinvpaswd,
            Self::ESME_RINVSYSID => Self::EsmeRinvsysid,
            Self::ESME_RCANCELFAIL => Self::EsmeRcancelfail,
            Self::ESME_RREPLACEFAIL => Self::EsmeRreplacefail,
            Self::ESME_RMSGQFUL => Self::EsmeRmsgqful,
            Self::ESME_RINVSERTYP => Self::EsmeRinvsertyp,
            Self::ESME_RINVNUMDESTS => Self::EsmeRinvnumdests,
            Self::ESME_RINVDLNAME => Self::EsmeRinvdlname,
            Self::ESME_RINVDESTFLAG => Self::EsmeRinvdestflag,
            Self::ESME_RINVSUBREP => Self::EsmeRinvsubrep,
            Self::ESME_RINVESMCLASS => Self::EsmeRinvesmclass,
            Self::ESME_RCNTSUBDL => Self::EsmeRcntsubdl,
            Self::ESME_RSUBMITFAIL => Self::EsmeRsubmitfail,
            Self::ESME_RINVSRCTON => Self::EsmeRinvsrcton,
            Self::ESME_RINVSRCNPI => Self::EsmeRinvsrcnpi,
            Self::ESME_RINVDSTTON => Self::EsmeRinvdstton,
            Self::ESME_RINVDSTNPI => Self::EsmeRinvdstnpi,
            Self::ESME_RINVSYSTYP => Self::EsmeRinvsystyp,
            Self::ESME_RINVREPFLAG => Self::EsmeRinvrepflag,
            Self::ESME_RINVNUMMSGS => Self::EsmeRinvnummsgs,
            Self::ESME_RTHROTTLED => Self::EsmeRthrottled,
            Self::ESME_RINVSCHED => Self::EsmeRinvsched,
            Self::ESME_RINVEXPIRY => Self::EsmeRinvexpiry,
            Self::ESME_RINVDFTMSGID => Self::EsmeRinvdftmsgid,
            Self::ESME_RX_T_APPN => Self::EsmeRxTAppn,
            Self::ESME_RX_P_APPN => Self::EsmeRxPAppn,
            Self::ESME_RX_R_APPN => Self::EsmeRxRAppn,
            Self::ESME_RQUERYFAIL => Self::EsmeRqueryfail,
            Self::ESME_RINVOPTPARSTREAM => Self::EsmeRinvoptparstream,
            Self::ESME_ROPTPARNOTALLWD => Self::EsmeRoptparnotallwd,
            Self::ESME_RINVPARLEN => Self::EsmeRinvparlen,
            Self::ESME_RMISSINGOPTPARAM => Self::EsmeRmissingoptparam,
            Self::ESME_RINVOPTPARAMVAL => Self::EsmeRinvoptparamval,
            Self::ESME_RDELIVERYFAILURE => Self::EsmeRdeliveryfailure,
            Self::ESME_RUNKNOWNERR => Self::EsmeRunknownerr,
            other => Self::Other(other),
        }
    }

    pub const fn as_u32(self) -> u32 {
        match self {
            Self::EsmeRok => Self::ESME_ROK,
            Self::EsmeRinvmsglen => Self::ESME_RINVMSGLEN,
            Self::EsmeRinvcmdlen => Self::ESME_RINVCMDLEN,
            Self::EsmeRinvcmdid => Self::ESME_RINVCMDID,
            Self::EsmeRinvbndsts => Self::ESME_RINVBNDSTS,
            Self::EsmeRalybnd => Self::ESME_RALYBND,
            Self::EsmeRinvprtflg => Self::ESME_RINVPRTFLG,
            Self::EsmeRinvregdlvflg => Self::ESME_RINVREGDLVFLG,
            Self::EsmeRsyserr => Self::ESME_RSYSERR,
            Self::EsmeRinvsrcadr => Self::ESME_RINVSRCADR,
            Self::EsmeRinvdstadr => Self::ESME_RINVDSTADR,
            Self::EsmeRinvmsgid => Self::ESME_RINVMSGID,
            Self::EsmeRbindfail => Self::ESME_RBINDFAIL,
            Self::EsmeRinvpaswd => Self::ESME_RINVPASWD,
            Self::EsmeRinvsysid => Self::ESME_RINVSYSID,
            Self::EsmeRcancelfail => Self::ESME_RCANCELFAIL,
            Self::EsmeRreplacefail => Self::ESME_RREPLACEFAIL,
            Self::EsmeRmsgqful => Self::ESME_RMSGQFUL,
            Self::EsmeRinvsertyp => Self::ESME_RINVSERTYP,
            Self::EsmeRinvnumdests => Self::ESME_RINVNUMDESTS,
            Self::EsmeRinvdlname => Self::ESME_RINVDLNAME,
            Self::EsmeRinvdestflag => Self::ESME_RINVDESTFLAG,
            Self::EsmeRinvsubrep => Self::ESME_RINVSUBREP,
            Self::EsmeRinvesmclass => Self::ESME_RINVESMCLASS,
            Self::EsmeRcntsubdl => Self::ESME_RCNTSUBDL,
            Self::EsmeRsubmitfail => Self::ESME_RSUBMITFAIL,
            Self::EsmeRinvsrcton => Self::ESME_RINVSRCTON,
            Self::EsmeRinvsrcnpi => Self::ESME_RINVSRCNPI,
            Self::EsmeRinvdstton => Self::ESME_RINVDSTTON,
            Self::EsmeRinvdstnpi => Self::ESME_RINVDSTNPI,
            Self::EsmeRinvsystyp => Self::ESME_RINVSYSTYP,
            Self::EsmeRinvrepflag => Self::ESME_RINVREPFLAG,
            Self::EsmeRinvnummsgs => Self::ESME_RINVNUMMSGS,
            Self::EsmeRthrottled => Self::ESME_RTHROTTLED,
            Self::EsmeRinvsched => Self::ESME_RINVSCHED,
            Self::EsmeRinvexpiry => Self::ESME_RINVEXPIRY,
            Self::EsmeRinvdftmsgid => Self::ESME_RINVDFTMSGID,
            Self::EsmeRxTAppn => Self::ESME_RX_T_APPN,
            Self::EsmeRxPAppn => Self::ESME_RX_P_APPN,
            Self::EsmeRxRAppn => Self::ESME_RX_R_APPN,
            Self::EsmeRqueryfail => Self::ESME_RQUERYFAIL,
            Self::EsmeRinvoptparstream => Self::ESME_RINVOPTPARSTREAM,
            Self::EsmeRoptparnotallwd => Self::ESME_ROPTPARNOTALLWD,
            Self::EsmeRinvparlen => Self::ESME_RINVPARLEN,
            Self::EsmeRmissingoptparam => Self::ESME_RMISSINGOPTPARAM,
            Self::EsmeRinvoptparamval => Self::ESME_RINVOPTPARAMVAL,
            Self::EsmeRdeliveryfailure => Self::ESME_RDELIVERYFAILURE,
            Self::EsmeRunknownerr => Self::ESME_RUNKNOWNERR,
            Self::Other(v) => v,
        }
    }

    pub const fn is_ok(self) -> bool {
        matches!(self, Self::EsmeRok)
    }

    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::EsmeRthrottled | Self::EsmeRmsgqful | Self::EsmeRsyserr | Self::EsmeRxTAppn
        )
    }
}

impl From<u32> for CommandStatus {
    fn from(v: u32) -> Self {
        Self::from_u32(v)
    }
}

impl From<CommandStatus> for u32 {
    fn from(s: CommandStatus) -> Self {
        s.as_u32()
    }
}

impl fmt::Display for CommandStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EsmeRok => f.write_str("ESME_ROK"),
            Self::EsmeRinvmsglen => f.write_str("ESME_RINVMSGLEN"),
            Self::EsmeRinvcmdlen => f.write_str("ESME_RINVCMDLEN"),
            Self::EsmeRinvcmdid => f.write_str("ESME_RINVCMDID"),
            Self::EsmeRinvbndsts => f.write_str("ESME_RINVBNDSTS"),
            Self::EsmeRalybnd => f.write_str("ESME_RALYBND"),
            Self::EsmeRinvprtflg => f.write_str("ESME_RINVPRTFLG"),
            Self::EsmeRinvregdlvflg => f.write_str("ESME_RINVREGDLVFLG"),
            Self::EsmeRsyserr => f.write_str("ESME_RSYSERR"),
            Self::EsmeRinvsrcadr => f.write_str("ESME_RINVSRCADR"),
            Self::EsmeRinvdstadr => f.write_str("ESME_RINVDSTADR"),
            Self::EsmeRinvmsgid => f.write_str("ESME_RINVMSGID"),
            Self::EsmeRbindfail => f.write_str("ESME_RBINDFAIL"),
            Self::EsmeRinvpaswd => f.write_str("ESME_RINVPASWD"),
            Self::EsmeRinvsysid => f.write_str("ESME_RINVSYSID"),
            Self::EsmeRcancelfail => f.write_str("ESME_RCANCELFAIL"),
            Self::EsmeRreplacefail => f.write_str("ESME_RREPLACEFAIL"),
            Self::EsmeRmsgqful => f.write_str("ESME_RMSGQFUL"),
            Self::EsmeRinvsertyp => f.write_str("ESME_RINVSERTYP"),
            Self::EsmeRinvnumdests => f.write_str("ESME_RINVNUMDESTS"),
            Self::EsmeRinvdlname => f.write_str("ESME_RINVDLNAME"),
            Self::EsmeRinvdestflag => f.write_str("ESME_RINVDESTFLAG"),
            Self::EsmeRinvsubrep => f.write_str("ESME_RINVSUBREP"),
            Self::EsmeRinvesmclass => f.write_str("ESME_RINVESMCLASS"),
            Self::EsmeRcntsubdl => f.write_str("ESME_RCNTSUBDL"),
            Self::EsmeRsubmitfail => f.write_str("ESME_RSUBMITFAIL"),
            Self::EsmeRinvsrcton => f.write_str("ESME_RINVSRCTON"),
            Self::EsmeRinvsrcnpi => f.write_str("ESME_RINVSRCNPI"),
            Self::EsmeRinvdstton => f.write_str("ESME_RINVDSTTON"),
            Self::EsmeRinvdstnpi => Self::fmt_code(f, "ESME_RINVDSTNPI"),
            Self::EsmeRinvsystyp => f.write_str("ESME_RINVSYSTYP"),
            Self::EsmeRinvrepflag => f.write_str("ESME_RINVREPFLAG"),
            Self::EsmeRinvnummsgs => f.write_str("ESME_RINVNUMMSGS"),
            Self::EsmeRthrottled => f.write_str("ESME_RTHROTTLED"),
            Self::EsmeRinvsched => f.write_str("ESME_RINVSCHED"),
            Self::EsmeRinvexpiry => f.write_str("ESME_RINVEXPIRY"),
            Self::EsmeRinvdftmsgid => f.write_str("ESME_RINVDFTMSGID"),
            Self::EsmeRxTAppn => f.write_str("ESME_RX_T_APPN"),
            Self::EsmeRxPAppn => f.write_str("ESME_RX_P_APPN"),
            Self::EsmeRxRAppn => f.write_str("ESME_RX_R_APPN"),
            Self::EsmeRqueryfail => f.write_str("ESME_RQUERYFAIL"),
            Self::EsmeRinvoptparstream => f.write_str("ESME_RINVOPTPARSTREAM"),
            Self::EsmeRoptparnotallwd => f.write_str("ESME_ROPTPARNOTALLWD"),
            Self::EsmeRinvparlen => f.write_str("ESME_RINVPARLEN"),
            Self::EsmeRmissingoptparam => f.write_str("ESME_RMISSINGOPTPARAM"),
            Self::EsmeRinvoptparamval => f.write_str("ESME_RINVOPTPARAMVAL"),
            Self::EsmeRdeliveryfailure => f.write_str("ESME_RDELIVERYFAILURE"),
            Self::EsmeRunknownerr => f.write_str("ESME_RUNKNOWNERR"),
            Self::Other(v) => write!(f, "ESME_OTHER(0x{v:08x})"),
        }
    }
}

impl CommandStatus {
    fn fmt_code(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
        f.write_str(s)
    }
}
