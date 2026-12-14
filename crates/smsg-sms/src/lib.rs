//! Clean-room SMS character encoding, multipart segmentation, MO reassembly,
//! and SMPP delivery receipt handling.

pub mod coding;
pub mod gsm0338;
pub mod reassembly;
pub mod receipt;
pub mod split;

pub use coding::{
    DataCoding, SmsEncodingError, decode_text, decode_text_with_shift, decode_text_with_udh,
    encode_text, gsm_message_class, is_binary_coding, is_flash_coding, is_gsm_message_class,
    is_sim_data_download, normalize_inbound_data_coding, validate_data_coding,
};
pub use gsm0338::{
    GSM7_CR, GSM7_ESC, GSM7_REPLACEMENT, GSM0338_BASIC, NBSP, NationalLanguage,
    NationalLanguageShift, UDH_IEI_NATIONAL_LANGUAGE_LOCKING_SHIFT,
    UDH_IEI_NATIONAL_LANGUAGE_SINGLE_SHIFT, decode_basic_byte_with_locking, decode_extension_byte,
    decode_extension_byte_with_single, decode_gsm0338_unpacked, decode_gsm0338_with_shift,
    encode_gsm0338_unpacked, encode_gsm0338_with_shift, pack_septets,
    select_national_language_shift, unpack_septets,
};
#[cfg(feature = "reassembly")]
pub use reassembly::{
    DEFAULT_MAX_REASSEMBLY_BYTES, DEFAULT_MAX_REASSEMBLY_ENTRIES, DEFAULT_REASSEMBLY_TTL,
    MoReassembler,
};
pub use reassembly::{
    MultipartHeader, detect_multipart, detect_multipart_with_nli, parse_udh_national_language,
    strip_udh_and_parse_nli, udh_body_offset,
};
pub use receipt::{
    DlrPduMode, ESM_CLASS_DELIVERY_RECEIPT, ESM_CLASS_INTERMEDIATE_NOTIFICATION,
    MAX_NUMERIC_ID_DIGITS, OutboundReceipt, OutboundReceiptParams, ParsedDlr,
    build_outbound_receipt, default_dlr_dlvrd_for_stat, default_dlr_err_for_stat,
    is_final_dlr_state, message_state_to_stat, normalize_dlr_stat, normalize_parsed_dlr_id,
    normalize_smsc_id, normalize_submit_resp_id, parse_dlr, parse_dlr_with_coding,
    stat_to_message_state,
};
pub use split::{ESM_CLASS_UDHI, SmsSegment, SplitMethod, segment_limits, split_sms};
