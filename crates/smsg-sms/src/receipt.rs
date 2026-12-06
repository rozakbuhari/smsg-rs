//! SMPP Delivery Receipt (DLR) parsing, SMSC message-ID normalization,
//! final-state classification, and outbound receipt construction.

use bytes::Bytes;
use compact_str::CompactString;
use regex::Regex;
use serde::{Deserialize, Serialize};
use smsg_core::DlrMsgIdBase;
use std::sync::LazyLock;

/// SMPP `esm_class` bit marking an SMSC Delivery Receipt (`deliver_sm` / `data_sm`).
pub const ESM_CLASS_DELIVERY_RECEIPT: u8 = 0x04;

/// Parsed fields of an inbound SMPP Delivery Receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDlr {
    pub id: CompactString,
    pub sub: CompactString,
    pub dlvrd: CompactString,
    pub submit_date: CompactString,
    pub done_date: CompactString,
    pub stat: CompactString,
    pub err: CompactString,
    pub text: CompactString,
}

/// Outbound SMPP PDU mode for delivering a receipt back to an ESME.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DlrPduMode {
    DeliverSm,
    DataSm,
}

/// Outbound SMPP delivery receipt ready to be serialized as `deliver_sm` or `data_sm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundReceipt {
    pub source_addr: CompactString,
    pub dest_addr: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub esm_class: u8,
    pub short_message: Option<Bytes>,
    pub receipted_message_id: CompactString,
    pub message_state: u8,
}

/// Parameters for [`build_outbound_receipt`].
#[derive(Debug, Clone, Copy)]
pub struct OutboundReceiptParams<'a> {
    pub original_source_addr: &'a str,
    pub original_source_ton: u8,
    pub original_source_npi: u8,
    pub original_dest_addr: &'a str,
    pub original_dest_ton: u8,
    pub original_dest_npi: u8,
    pub message_id: &'a str,
    pub stat: &'a str,
    pub err: &'a str,
    pub sub: &'a str,
    pub dlvrd: &'a str,
    pub submit_date: &'a str,
    pub done_date: &'a str,
    pub text: &'a str,
    pub mode: DlrPduMode,
}

static RE_TEXT_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\btext:(.*)$").expect("valid regex"));
static RE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bid:(\S+)").expect("valid regex"));
static RE_SUB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsub:(\S+)").expect("valid regex"));
static RE_DLVRD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bdlvrd:(\S+)").expect("valid regex"));
static RE_SUBMIT_DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsubmit[ _]+date:(\S+)").expect("valid regex"));
static RE_DONE_DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bdone[ _]+date:(\S+)").expect("valid regex"));
static RE_STAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bstat:(\S+)").expect("valid regex"));
static RE_ERR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\berr:(\S+)").expect("valid regex"));

/// Map an SMPP v3.4/v5.0 `message_state` TLV byte (`0..=9`) to its canonical DLR `stat` string.
#[inline]
pub const fn message_state_to_stat(state: u8) -> Option<&'static str> {
    match state {
        0 => Some("SCHEDULED"),
        1 => Some("ENROUTE"),
        2 => Some("DELIVRD"),
        3 => Some("EXPIRED"),
        4 => Some("DELETED"),
        5 => Some("UNDELIV"),
        6 => Some("ACCEPTD"),
        7 => Some("UNKNOWN"),
        8 => Some("REJECTD"),
        9 => Some("SKIPPED"),
        _ => None,
    }
}

/// Normalize real-world carrier DLR `stat` variants to canonical SMPP state strings.
///
/// For example: `"DELIVERED"` -> `"DELIVRD"`, `"UNDELIVERABLE"` -> `"UNDELIV"`,
/// `"ACCEPTED"` -> `"ACCEPTD"`, `"REJECTED"` -> `"REJECTD"`, plus case normalization.
pub fn normalize_dlr_stat(stat: &str) -> CompactString {
    let trimmed = stat.trim();
    if trimmed.eq_ignore_ascii_case("DELIVRD") || trimmed.eq_ignore_ascii_case("DELIVERED") {
        CompactString::const_new("DELIVRD")
    } else if trimmed.eq_ignore_ascii_case("EXPIRED") {
        CompactString::const_new("EXPIRED")
    } else if trimmed.eq_ignore_ascii_case("DELETED") {
        CompactString::const_new("DELETED")
    } else if trimmed.eq_ignore_ascii_case("UNDELIV")
        || trimmed.eq_ignore_ascii_case("UNDELIVERABLE")
        || trimmed.eq_ignore_ascii_case("UNDELIVERED")
    {
        CompactString::const_new("UNDELIV")
    } else if trimmed.eq_ignore_ascii_case("ACCEPTD") || trimmed.eq_ignore_ascii_case("ACCEPTED") {
        CompactString::const_new("ACCEPTD")
    } else if trimmed.eq_ignore_ascii_case("UNKNOWN") {
        CompactString::const_new("UNKNOWN")
    } else if trimmed.eq_ignore_ascii_case("REJECTD") || trimmed.eq_ignore_ascii_case("REJECTED") {
        CompactString::const_new("REJECTD")
    } else if trimmed.eq_ignore_ascii_case("ENROUTE") {
        CompactString::const_new("ENROUTE")
    } else if trimmed.eq_ignore_ascii_case("SKIPPED") {
        CompactString::const_new("SKIPPED")
    } else if trimmed.eq_ignore_ascii_case("SCHEDULED") {
        CompactString::const_new("SCHEDULED")
    } else {
        CompactString::from(trimmed.to_ascii_uppercase())
    }
}

/// Map a DLR `stat` string to its SMPP v3.4/v5.0 `message_state` TLV byte (`7` = `UNKNOWN` fallback).
#[inline]
pub fn stat_to_message_state(stat: &str) -> u8 {
    let trimmed = stat.trim();
    if trimmed.eq_ignore_ascii_case("SCHEDULED") {
        0
    } else if trimmed.eq_ignore_ascii_case("ENROUTE") {
        1
    } else if trimmed.eq_ignore_ascii_case("DELIVRD") || trimmed.eq_ignore_ascii_case("DELIVERED") {
        2
    } else if trimmed.eq_ignore_ascii_case("EXPIRED") {
        3
    } else if trimmed.eq_ignore_ascii_case("DELETED") {
        4
    } else if trimmed.eq_ignore_ascii_case("UNDELIV")
        || trimmed.eq_ignore_ascii_case("UNDELIVERABLE")
        || trimmed.eq_ignore_ascii_case("UNDELIVERED")
    {
        5
    } else if trimmed.eq_ignore_ascii_case("ACCEPTD") || trimmed.eq_ignore_ascii_case("ACCEPTED") {
        6
    } else if trimmed.eq_ignore_ascii_case("REJECTD") || trimmed.eq_ignore_ascii_case("REJECTED") {
        8
    } else if trimmed.eq_ignore_ascii_case("SKIPPED") {
        9
    } else {
        7
    }
}

/// Default 3-digit SMPP DLR `err` code for synthetic or TLV-only receipts without a carrier `err`.
///
/// Mirrors the canonical SMPP message state numbers (`DELIVRD` -> `"000"`, `ENROUTE` -> `"001"`,
/// `EXPIRED` -> `"003"`, `DELETED` -> `"004"`, `UNDELIV` -> `"005"`, `ACCEPTD` -> `"006"`,
/// `UNKNOWN` -> `"007"`, `REJECTD` -> `"008"`, `SKIPPED` -> `"009"`).
#[inline]
pub fn default_dlr_err_for_stat(stat: &str) -> &'static str {
    match stat_to_message_state(stat) {
        0 | 2 => "000",
        1 => "001",
        3 => "003",
        4 => "004",
        5 => "005",
        6 => "006",
        8 => "008",
        9 => "009",
        _ => "007",
    }
}

/// Default 3-digit SMPP DLR `dlvrd` count for synthetic or TLV-only receipts without a carrier `dlvrd`.
#[inline]
pub fn default_dlr_dlvrd_for_stat(stat: &str) -> &'static str {
    match stat_to_message_state(stat) {
        1 | 2 | 6 | 7 => "001",
        _ => "000",
    }
}

/// Parse an inbound SMPP Delivery Receipt from `short_message`, optional `message_payload` TLV,
/// and optional `receipted_message_id` / `message_state` TLVs.
///
/// - TLVs (`receipted_message_id` and `message_state`) take highest priority.
/// - Remaining fields are extracted via lossy UTF-8 regex from `short_message` (or `message_payload`
///   when `short_message` is empty).
/// - `sub`, `dlvrd`, and `err` are zero-padded to 3 characters when present.
/// - Missing optional fields default to `"ND"` (`text` defaults to `""`).
/// - Returns `Some(ParsedDlr)` if and only if both `id` and `stat` are present.
pub fn parse_dlr(
    short_message: &[u8],
    message_payload: Option<&[u8]>,
    receipted_message_id: Option<&str>,
    message_state: Option<u8>,
) -> Option<ParsedDlr> {
    let raw = if !short_message.is_empty() {
        short_message
    } else {
        message_payload.unwrap_or(&[])
    };

    let body = String::from_utf8_lossy(raw);

    // Split off `text:` / `Text:` first so arbitrary message text cannot shadow metadata keys.
    let (meta, text) = if let Some(m) = RE_TEXT_SPLIT.captures(&body) {
        let full = m.get(0).unwrap();
        let text_val = m.get(1).map_or("", |g| g.as_str());
        (&body[..full.start()], CompactString::new(text_val))
    } else {
        (body.as_ref(), CompactString::default())
    };

    let id = receipted_message_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(CompactString::new)
        .or_else(|| capture_field(&RE_ID, meta).map(CompactString::new))?;

    let stat = message_state
        .and_then(message_state_to_stat)
        .map(CompactString::const_new)
        .or_else(|| capture_field(&RE_STAT, meta).map(normalize_dlr_stat))?;

    let sub = capture_field(&RE_SUB, meta)
        .map(zero_pad_3)
        .unwrap_or_else(|| CompactString::const_new("ND"));
    let dlvrd = capture_field(&RE_DLVRD, meta)
        .map(zero_pad_3)
        .unwrap_or_else(|| CompactString::const_new("ND"));
    let submit_date = capture_field(&RE_SUBMIT_DATE, meta)
        .map(CompactString::new)
        .unwrap_or_else(|| CompactString::const_new("ND"));
    let done_date = capture_field(&RE_DONE_DATE, meta)
        .map(CompactString::new)
        .unwrap_or_else(|| CompactString::const_new("ND"));
    let err = capture_field(&RE_ERR, meta)
        .map(zero_pad_3)
        .unwrap_or_else(|| CompactString::const_new("ND"));

    Some(ParsedDlr {
        id,
        sub,
        dlvrd,
        submit_date,
        done_date,
        stat,
        err,
        text,
    })
}

#[inline]
fn capture_field<'a>(re: &Regex, text: &'a str) -> Option<&'a str> {
    re.captures(text).and_then(|c| c.get(1)).map(|m| m.as_str())
}

fn zero_pad_3(val: &str) -> CompactString {
    match val.len() {
        0 => CompactString::const_new("000"),
        1 => {
            let mut s = CompactString::with_capacity(3);
            s.push_str("00");
            s.push_str(val);
            s
        }
        2 => {
            let mut s = CompactString::with_capacity(3);
            s.push('0');
            s.push_str(val);
            s
        }
        _ => CompactString::new(val),
    }
}

/// Normalize an SMSC message ID according to the connector's `DlrMsgIdBase`.
///
/// - `Same`: strips leading `'0'`s (preserving `"0"` if all zeros) and uppercases.
/// - `RespHexDlrDec`: converts a decimal DLR ID into uppercase hex (matching hex `submit_sm_resp`).
/// - `RespDecDlrHex`: converts a hexadecimal DLR ID into decimal (matching decimal `submit_sm_resp`).
pub fn normalize_smsc_id(id: &str, base: DlrMsgIdBase) -> CompactString {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return CompactString::default();
    }

    match base {
        DlrMsgIdBase::Same => strip_leading_zeros_upper(trimmed),
        DlrMsgIdBase::RespHexDlrDec => {
            if let Ok(n) = trimmed.parse::<u128>() {
                CompactString::from(format!("{n:X}"))
            } else {
                strip_leading_zeros_upper(trimmed)
            }
        }
        DlrMsgIdBase::RespDecDlrHex => {
            let hex_str = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if let Ok(n) = u128::from_str_radix(hex_str, 16) {
                CompactString::from(format!("{n}"))
            } else {
                strip_leading_zeros_upper(trimmed)
            }
        }
    }
}

fn strip_leading_zeros_upper(s: &str) -> CompactString {
    let candidate = if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        rest
    } else {
        s
    };
    let stripped = candidate.trim_start_matches('0');
    if stripped.is_empty() {
        CompactString::const_new("0")
    } else {
        CompactString::from(stripped.to_ascii_uppercase())
    }
}

/// Returns `true` if `stat` is a terminal/final SMPP delivery state.
#[inline]
pub fn is_final_dlr_state(stat: &str) -> bool {
    let trimmed = stat.trim();
    trimmed.eq_ignore_ascii_case("DELIVRD")
        || trimmed.eq_ignore_ascii_case("DELIVERED")
        || trimmed.eq_ignore_ascii_case("EXPIRED")
        || trimmed.eq_ignore_ascii_case("DELETED")
        || trimmed.eq_ignore_ascii_case("UNDELIV")
        || trimmed.eq_ignore_ascii_case("UNDELIVERABLE")
        || trimmed.eq_ignore_ascii_case("UNDELIVERED")
        || trimmed.eq_ignore_ascii_case("REJECTD")
        || trimmed.eq_ignore_ascii_case("REJECTED")
        || trimmed.eq_ignore_ascii_case("SKIPPED")
}

/// Construct an [`OutboundReceipt`] for an ESME, swapping `source <-> dest` addresses
/// and `TON/NPI`, setting `esm_class = 0x04`, and formatting `short_message` for
/// `DlrPduMode::DeliverSm` (or `None` for `DlrPduMode::DataSm`).
pub fn build_outbound_receipt(params: OutboundReceiptParams<'_>) -> OutboundReceipt {
    let message_state = stat_to_message_state(params.stat);
    let short_message = match params.mode {
        DlrPduMode::DeliverSm => {
            let text = format!(
                "id:{} sub:{} dlvrd:{} submit date:{} done date:{} stat:{} err:{} text:{}",
                params.message_id,
                params.sub,
                params.dlvrd,
                params.submit_date,
                params.done_date,
                params.stat,
                params.err,
                params.text,
            );
            Some(Bytes::from(text))
        }
        DlrPduMode::DataSm => None,
    };

    OutboundReceipt {
        source_addr: CompactString::new(params.original_dest_addr),
        dest_addr: CompactString::new(params.original_source_addr),
        source_addr_ton: params.original_dest_ton,
        source_addr_npi: params.original_dest_npi,
        dest_addr_ton: params.original_source_ton,
        dest_addr_npi: params.original_source_npi,
        esm_class: ESM_CLASS_DELIVERY_RECEIPT,
        short_message,
        receipted_message_id: CompactString::new(params.message_id),
        message_state,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_standard_dlr() {
        let raw = b"id:1234567890 sub:1 dlvrd:1 submit date:2612050715 done date:2612050716 stat:DELIVRD err:0 text:Hello world";
        let dlr = parse_dlr(raw, None, None, None).unwrap();
        assert_eq!(dlr.id, "1234567890");
        assert_eq!(dlr.sub, "001");
        assert_eq!(dlr.dlvrd, "001");
        assert_eq!(dlr.submit_date, "2612050715");
        assert_eq!(dlr.done_date, "2612050716");
        assert_eq!(dlr.stat, "DELIVRD");
        assert_eq!(dlr.err, "000");
        assert_eq!(dlr.text, "Hello world");
    }

    #[test]
    fn parse_dlr_tlvs_take_priority_and_defaults_missing() {
        let raw = b"id:OLD_ID stat:ENROUTE Text:partial";
        let dlr = parse_dlr(raw, None, Some("TLV_ID"), Some(2)).unwrap();
        assert_eq!(dlr.id, "TLV_ID");
        assert_eq!(dlr.stat, "DELIVRD");
        assert_eq!(dlr.sub, "ND");
        assert_eq!(dlr.dlvrd, "ND");
        assert_eq!(dlr.submit_date, "ND");
        assert_eq!(dlr.done_date, "ND");
        assert_eq!(dlr.err, "ND");
        assert_eq!(dlr.text, "partial");

        // TLV-only DLR with empty short_message
        let tlv_only = parse_dlr(b"", None, Some("MSG-99"), Some(8)).unwrap();
        assert_eq!(tlv_only.id, "MSG-99");
        assert_eq!(tlv_only.stat, "REJECTD");
        assert_eq!(tlv_only.text, "");

        // Missing stat -> None
        assert!(parse_dlr(b"id:ONLY_ID", None, None, None).is_none());
        // Missing id -> None
        assert!(parse_dlr(b"stat:DELIVRD", None, None, None).is_none());
    }

    #[test]
    fn parse_dlr_with_non_utf8_text_and_message_payload() {
        let mut payload =
            b"id:ABC123 sub:001 dlvrd:001 submit date:2612050700 done date:2612050701 stat:DELIVRD err:000 text:"
                .to_vec();
        payload.extend_from_slice(&[0xFF, 0xFE, 0x80, b'o', b'k']);

        let dlr = parse_dlr(b"", Some(&payload), None, None).unwrap();
        assert_eq!(dlr.id, "ABC123");
        assert_eq!(dlr.stat, "DELIVRD");
        assert!(dlr.text.ends_with("ok"));
        assert!(dlr.text.contains('\u{FFFD}'));
    }

    #[test]
    fn normalize_smsc_id_all_bases() {
        assert_eq!(normalize_smsc_id("0000", DlrMsgIdBase::Same), "0");
        assert_eq!(normalize_smsc_id("00ab12", DlrMsgIdBase::Same), "AB12");
        assert_eq!(
            normalize_smsc_id("006699", DlrMsgIdBase::RespHexDlrDec),
            "1A2B"
        );
        assert_eq!(normalize_smsc_id("000", DlrMsgIdBase::RespHexDlrDec), "0");
        assert_eq!(
            normalize_smsc_id("001a2b", DlrMsgIdBase::RespDecDlrHex),
            "6699"
        );
        assert_eq!(normalize_smsc_id("0000", DlrMsgIdBase::RespDecDlrHex), "0");
    }

    #[test]
    fn final_dlr_states() {
        for s in [
            "DELIVRD",
            "DELIVERED",
            "EXPIRED",
            "DELETED",
            "UNDELIV",
            "UNDELIVERABLE",
            "REJECTD",
            "REJECTED",
            "SKIPPED",
        ] {
            assert!(is_final_dlr_state(s), "expected {s} to be final");
        }
        for s in ["ENROUTE", "ACCEPTD", "ACCEPTED", "UNKNOWN", "SCHEDULED", ""] {
            assert!(!is_final_dlr_state(s), "expected {s} not to be final");
        }
    }

    #[test]
    fn parse_dlr_vendor_quirks_mixed_case_12digit_and_status_variants() {
        let raw = b"ID:0000ab12 SUB:1 DLVRD:1 Submit Date:261205071530 Done Date:261205071645 STAT:DELIVERED ERR:0";
        let dlr = parse_dlr(raw, None, None, None).unwrap();
        assert_eq!(dlr.id, "0000ab12");
        assert_eq!(dlr.sub, "001");
        assert_eq!(dlr.dlvrd, "001");
        assert_eq!(dlr.submit_date, "261205071530");
        assert_eq!(dlr.done_date, "261205071645");
        assert_eq!(dlr.stat, "DELIVRD");
        assert_eq!(dlr.err, "000");
        assert_eq!(dlr.text, "");
        assert!(is_final_dlr_state(&dlr.stat));
        assert_eq!(stat_to_message_state("DELIVERED"), 2);
        assert_eq!(stat_to_message_state("SKIPPED"), 9);
        assert_eq!(message_state_to_stat(9), Some("SKIPPED"));

        // Uppercase TEXT: split does not let embedded stat: shadow metadata
        let raw_upper_text = b"id:M1 stat:UNDELIVERABLE TEXT:stat:DELIVRD id:FAKE";
        let dlr2 = parse_dlr(raw_upper_text, None, None, None).unwrap();
        assert_eq!(dlr2.id, "M1");
        assert_eq!(dlr2.stat, "UNDELIV");
        assert_eq!(dlr2.text, "stat:DELIVRD id:FAKE");

        // 0x hex prefix normalization
        assert_eq!(normalize_smsc_id("0x001a2b", DlrMsgIdBase::Same), "1A2B");
    }

    #[test]
    fn build_outbound_receipt_swaps_addresses_and_ton_npi() {
        let deliver = build_outbound_receipt(OutboundReceiptParams {
            original_source_addr: "SENDER",
            original_source_ton: 5,
            original_source_npi: 0,
            original_dest_addr: "628123456789",
            original_dest_ton: 1,
            original_dest_npi: 1,
            message_id: "MSG-42",
            stat: "DELIVRD",
            err: "000",
            sub: "001",
            dlvrd: "001",
            submit_date: "2612050700",
            done_date: "2612050701",
            text: "Hello",
            mode: DlrPduMode::DeliverSm,
        });
        assert_eq!(deliver.source_addr, "628123456789");
        assert_eq!(deliver.source_addr_ton, 1);
        assert_eq!(deliver.source_addr_npi, 1);
        assert_eq!(deliver.dest_addr, "SENDER");
        assert_eq!(deliver.dest_addr_ton, 5);
        assert_eq!(deliver.dest_addr_npi, 0);
        assert_eq!(deliver.esm_class, 0x04);
        assert_eq!(deliver.message_state, 2);
        assert_eq!(deliver.receipted_message_id, "MSG-42");
        let parsed = parse_dlr(deliver.short_message.as_ref().unwrap(), None, None, None).unwrap();
        assert_eq!(parsed.id, "MSG-42");
        assert_eq!(parsed.stat, "DELIVRD");
        assert_eq!(parsed.text, "Hello");

        let data = build_outbound_receipt(OutboundReceiptParams {
            original_source_addr: "SENDER",
            original_source_ton: 5,
            original_source_npi: 0,
            original_dest_addr: "628123456789",
            original_dest_ton: 1,
            original_dest_npi: 1,
            message_id: "MSG-42",
            stat: "UNDELIV",
            err: "005",
            sub: "001",
            dlvrd: "000",
            submit_date: "2612050700",
            done_date: "2612050701",
            text: "",
            mode: DlrPduMode::DataSm,
        });
        assert!(data.short_message.is_none());
        assert_eq!(data.message_state, 5);
        assert_eq!(data.esm_class, 0x04);
    }

    #[test]
    fn default_dlr_err_and_dlvrd_match_canonical_smpp_states() {
        let cases = [
            ("DELIVRD", "000", "001"),
            ("ENROUTE", "001", "001"),
            ("EXPIRED", "003", "000"),
            ("DELETED", "004", "000"),
            ("UNDELIV", "005", "000"),
            ("ACCEPTD", "006", "001"),
            ("UNKNOWN", "007", "001"),
            ("REJECTD", "008", "000"),
            ("SKIPPED", "009", "000"),
        ];
        for (stat, expected_err, expected_dlvrd) in cases {
            assert_eq!(
                default_dlr_err_for_stat(stat),
                expected_err,
                "err mismatch for {stat}"
            );
            assert_eq!(
                default_dlr_dlvrd_for_stat(stat),
                expected_dlvrd,
                "dlvrd mismatch for {stat}"
            );
        }
    }
}
