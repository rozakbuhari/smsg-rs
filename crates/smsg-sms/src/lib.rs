//! Clean-room SMS character encoding, multipart segmentation, MO reassembly,
//! and SMPP delivery receipt handling.

pub mod coding;
pub mod gsm0338;
pub mod reassembly;
pub mod receipt;
pub mod split;

pub use coding::{
    DataCoding, SmsEncodingError, decode_text, encode_text, gsm_message_class, is_binary_coding,
    is_flash_coding, is_gsm_message_class, is_sim_data_download, normalize_inbound_data_coding,
    validate_data_coding,
};
pub use gsm0338::{
    GSM7_ESC, GSM7_REPLACEMENT, GSM0338_BASIC, NBSP, decode_extension_byte,
    decode_gsm0338_unpacked, encode_gsm0338_unpacked, pack_septets, unpack_septets,
};
pub use reassembly::{DEFAULT_REASSEMBLY_TTL, MoReassembler, MultipartHeader, detect_multipart};
pub use receipt::{
    DlrPduMode, ESM_CLASS_DELIVERY_RECEIPT, OutboundReceipt, OutboundReceiptParams, ParsedDlr,
    build_outbound_receipt, default_dlr_dlvrd_for_stat, default_dlr_err_for_stat,
    is_final_dlr_state, message_state_to_stat, normalize_dlr_stat, normalize_smsc_id, parse_dlr,
    stat_to_message_state,
};
pub use split::{ESM_CLASS_UDHI, SmsSegment, SplitMethod, segment_limits, split_sms};
