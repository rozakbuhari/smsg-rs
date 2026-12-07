//! SMPP Delivery Receipt (DLR) parsing, SMSC message-ID normalization,
//! final-state classification, and outbound receipt construction.

use bytes::Bytes;
use compact_str::CompactString;
use regex::Regex;
use serde::{Deserialize, Serialize};
use smsg_core::DlrMsgIdBase;
use std::borrow::Cow;
use std::sync::LazyLock;

/// SMPP `esm_class` bit marking an SMSC Delivery Receipt (`deliver_sm` / `data_sm`).
pub const ESM_CLASS_DELIVERY_RECEIPT: u8 = 0x04;

/// SMPP `esm_class` bits (`0x3C` mask) marking an Intermediate Delivery Notification.
pub const ESM_CLASS_INTERMEDIATE_NOTIFICATION: u8 = 0x20;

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
    /// `true` when `id` was extracted from the `receipted_message_id` TLV (`0x001E`)
    /// rather than from the DLR body text (`id:...`).
    #[serde(default)]
    pub id_from_tlv: bool,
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
static RE_ANY_META_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:id|sub|dlvrd|submit[ _]*date|done[ _]*date|stat|err):")
        .expect("valid regex")
});
static RE_TRAILING_ERR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\berr:\s*(\S+)\s*$").expect("valid regex"));
static RE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bid:\s*(\S+)").expect("valid regex"));
static RE_SUB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsub:\s*(\S+)").expect("valid regex"));
static RE_DLVRD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bdlvrd:\s*(\S+)").expect("valid regex"));
static RE_SUBMIT_DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsubmit[ _]*date:\s*(\S+)").expect("valid regex"));
static RE_DONE_DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bdone[ _]*date:\s*(\S+)").expect("valid regex"));
static RE_STAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bstat:\s*(\S+)").expect("valid regex"));
static RE_ERR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\berr:\s*(\S+)").expect("valid regex"));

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
/// and optional `receipted_message_id` / `message_state` TLVs (assuming default/ASCII `data_coding = 0`).
///
/// For carriers that encode DLR text in UTF-16BE (`data_coding = 8`) or other SMPP encodings,
/// use [`parse_dlr_with_coding`].
pub fn parse_dlr(
    short_message: &[u8],
    message_payload: Option<&[u8]>,
    receipted_message_id: Option<&str>,
    message_state: Option<u8>,
) -> Option<ParsedDlr> {
    parse_dlr_with_coding(
        short_message,
        message_payload,
        receipted_message_id,
        message_state,
        0,
    )
}

/// Parse an inbound SMPP Delivery Receipt using the PDU's `data_coding` (supporting UTF-16BE
/// `data_coding = 8` and other SMPP character encodings).
///
/// - TLVs (`receipted_message_id` and `message_state`) take highest priority; `id_from_tlv`
///   records whether `id` came from `receipted_message_id` so callers avoid double-converting
///   `DlrMsgIdBase`.
/// - Handles `text:` placed either at the end (protecting metadata from arbitrary user text)
///   or before `stat:` / `err:`.
/// - Accepts optional spaces after colons (`id: 123`) and `submitdate:` / `donedate:`.
/// - `sub`, `dlvrd`, and `err` are zero-padded to 3 characters when present.
/// - Missing optional fields default to `"ND"` (`text` defaults to `""`).
/// - Returns `Some(ParsedDlr)` if and only if both `id` and `stat` are present.
pub fn parse_dlr_with_coding(
    short_message: &[u8],
    message_payload: Option<&[u8]>,
    receipted_message_id: Option<&str>,
    message_state: Option<u8>,
    data_coding: u8,
) -> Option<ParsedDlr> {
    let raw = if !short_message.is_empty() {
        short_message
    } else {
        message_payload.unwrap_or(&[])
    };

    let body: Cow<'_, str> = match crate::coding::normalize_inbound_data_coding(data_coding) {
        3 | 5 | 6 | 7 | 8 | 9 | 10 | 13 | 14 => {
            Cow::Owned(crate::coding::decode_text(raw, data_coding))
        }
        _ => String::from_utf8_lossy(raw),
    };

    let tlv_id = receipted_message_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(CompactString::new);
    let tlv_stat = message_state
        .and_then(message_state_to_stat)
        .map(CompactString::const_new);

    // Split off `text:` / `Text:` first so trailing user text cannot shadow metadata keys,
    // while still recovering trailing `stat:` / `err:` when a carrier puts `text:` mid-body.
    let (meta_head, meta_tail, text) = if let Some(m) = RE_TEXT_SPLIT.captures(&body) {
        let full = m.get(0).unwrap();
        let before = &body[..full.start()];
        let after = m.get(1).map_or("", |g| g.as_str());

        let has_id_before = tlv_id.is_some() || capture_field(&RE_ID, before).is_some();
        let has_stat_before = tlv_stat.is_some() || capture_field(&RE_STAT, before).is_some();

        if !has_id_before || !has_stat_before {
            if let Some(key_match) = RE_ANY_META_KEY.find(after) {
                let text_part = after[..key_match.start()].trim_end();
                let tail_part = &after[key_match.start()..];
                (before, tail_part, CompactString::new(text_part))
            } else {
                (before, "", CompactString::new(after))
            }
        } else if capture_field(&RE_ERR, before).is_none()
            && let Some(err_match) = RE_TRAILING_ERR.find(after)
        {
            let text_part = after[..err_match.start()].trim_end();
            let tail_part = &after[err_match.start()..];
            (before, tail_part, CompactString::new(text_part))
        } else {
            (before, "", CompactString::new(after))
        }
    } else {
        (body.as_ref(), "", CompactString::default())
    };

    let find_meta = |re: &Regex| {
        capture_field(re, meta_head).or_else(|| {
            if meta_tail.is_empty() {
                None
            } else {
                capture_field(re, meta_tail)
            }
        })
    };

    let (id, id_from_tlv) = match tlv_id {
        Some(tid) => (tid, true),
        None => (CompactString::new(find_meta(&RE_ID)?), false),
    };

    let stat = tlv_stat.or_else(|| find_meta(&RE_STAT).map(normalize_dlr_stat))?;

    let sub = find_meta(&RE_SUB)
        .map(zero_pad_3)
        .unwrap_or_else(|| CompactString::const_new("ND"));
    let dlvrd = find_meta(&RE_DLVRD)
        .map(zero_pad_3)
        .unwrap_or_else(|| CompactString::const_new("ND"));
    let submit_date = find_meta(&RE_SUBMIT_DATE)
        .map(CompactString::new)
        .unwrap_or_else(|| CompactString::const_new("ND"));
    let done_date = find_meta(&RE_DONE_DATE)
        .map(CompactString::new)
        .unwrap_or_else(|| CompactString::const_new("ND"));
    let err = find_meta(&RE_ERR)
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
        id_from_tlv,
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

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Normalize an inbound DLR SMSC message ID according to the connector's `DlrMsgIdBase`.
///
/// - `Same`: preserves the trimmed ID verbatim (preserving case-sensitive alphanumeric/Base64 IDs
///   and significant leading zeros).
/// - `RespHexDlrDec`: converts a decimal DLR ID (including arbitrary-precision `>128`-bit integers)
///   into uppercase hex (matching hex `submit_sm_resp`).
/// - `RespDecDlrHex`: converts a hexadecimal DLR ID (including arbitrary-precision `>128`-bit
///   integers, with optional `0x`/`0X` prefix) into decimal (matching decimal `submit_sm_resp`).
pub fn normalize_smsc_id(id: &str, base: DlrMsgIdBase) -> CompactString {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return CompactString::default();
    }

    match base {
        DlrMsgIdBase::Same => CompactString::new(trimmed),
        DlrMsgIdBase::RespHexDlrDec => {
            decimal_str_to_upper_hex(trimmed).unwrap_or_else(|| CompactString::new(trimmed))
        }
        DlrMsgIdBase::RespDecDlrHex => {
            hex_str_to_decimal(trimmed).unwrap_or_else(|| CompactString::new(trimmed))
        }
    }
}

/// Normalize a `submit_sm_resp.message_id` (or `receipted_message_id` TLV) for correlation
/// under the connector's `DlrMsgIdBase`:
/// - `Same`: preserves the trimmed ID verbatim (case & leading zeros intact).
/// - `RespHexDlrDec`: canonicalizes valid hex (strip optional `0x`, leading zeros, uppercase).
/// - `RespDecDlrHex`: canonicalizes valid decimal (strip leading zeros).
pub fn normalize_submit_resp_id(id: &str, base: DlrMsgIdBase) -> CompactString {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return CompactString::default();
    }
    match base {
        DlrMsgIdBase::Same => CompactString::new(trimmed),
        DlrMsgIdBase::RespHexDlrDec => {
            let hex_str = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if !hex_str.is_empty() && hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                let stripped = hex_str.trim_start_matches('0');
                if stripped.is_empty() {
                    CompactString::const_new("0")
                } else {
                    CompactString::from(stripped.to_ascii_uppercase())
                }
            } else {
                CompactString::new(trimmed)
            }
        }
        DlrMsgIdBase::RespDecDlrHex => {
            if trimmed.bytes().all(|b| b.is_ascii_digit()) {
                let stripped = trimmed.trim_start_matches('0');
                if stripped.is_empty() {
                    CompactString::const_new("0")
                } else {
                    CompactString::new(stripped)
                }
            } else {
                CompactString::new(trimmed)
            }
        }
    }
}

/// Normalize a [`ParsedDlr`]'s message ID without double-converting `receipted_message_id` TLVs.
///
/// When `parsed.id_from_tlv` is `true`, the ID came from TLV `0x001E` (already in the same base
/// as `submit_sm_resp`), so [`normalize_submit_resp_id`] is used instead of base-converting it.
pub fn normalize_parsed_dlr_id(parsed: &ParsedDlr, base: DlrMsgIdBase) -> CompactString {
    if parsed.id_from_tlv {
        normalize_submit_resp_id(&parsed.id, base)
    } else {
        normalize_smsc_id(&parsed.id, base)
    }
}

fn decimal_str_to_upper_hex(s: &str) -> Option<CompactString> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = s.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some(CompactString::const_new("0"));
    }
    if trimmed.len() <= 38
        && let Ok(n) = trimmed.parse::<u128>()
    {
        return Some(CompactString::from(format!("{n:X}")));
    }

    // Arbitrary-precision base-10 -> base-16 long division.
    let mut digits: Vec<u8> = trimmed.bytes().map(|b| b - b'0').collect();
    let mut hex_rev = Vec::with_capacity(digits.len());
    while !digits.is_empty() {
        let mut rem: u32 = 0;
        let mut next = Vec::with_capacity(digits.len());
        for d in digits {
            let cur = rem * 10 + (d as u32);
            let q = (cur / 16) as u8;
            rem = cur % 16;
            if !next.is_empty() || q != 0 {
                next.push(q);
            }
        }
        hex_rev.push(HEX_UPPER[rem as usize]);
        digits = next;
    }
    hex_rev.reverse();
    let out = std::str::from_utf8(&hex_rev).ok()?;
    Some(CompactString::new(out))
}

fn hex_str_to_decimal(s: &str) -> Option<CompactString> {
    let hex_str = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex_str.is_empty() || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let trimmed = hex_str.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some(CompactString::const_new("0"));
    }
    if trimmed.len() <= 32
        && let Ok(n) = u128::from_str_radix(trimmed, 16)
    {
        return Some(CompactString::from(format!("{n}")));
    }

    // Arbitrary-precision base-16 -> base-10 multiply-and-add.
    let mut dec_rev: Vec<u8> = vec![0];
    for b in trimmed.bytes() {
        let val = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return None,
        };
        let mut carry = val;
        for digit in &mut dec_rev {
            let cur = (*digit as u32) * 16 + carry;
            *digit = (cur % 10) as u8;
            carry = cur / 10;
        }
        while carry > 0 {
            dec_rev.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    dec_rev.reverse();
    let mut out = String::with_capacity(dec_rev.len());
    for d in dec_rev {
        out.push((b'0' + d) as char);
    }
    Some(CompactString::from(out))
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
        // Same preserves case-sensitive IDs and significant leading zeros verbatim.
        assert_eq!(normalize_smsc_id("0000", DlrMsgIdBase::Same), "0000");
        assert_eq!(normalize_smsc_id("00ab12", DlrMsgIdBase::Same), "00ab12");
        assert_eq!(normalize_smsc_id("aB3x", DlrMsgIdBase::Same), "aB3x");
        assert_ne!(
            normalize_smsc_id("aB3x", DlrMsgIdBase::Same),
            normalize_smsc_id("AB3X", DlrMsgIdBase::Same)
        );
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

        // 0x hex prefix normalization on RespDecDlrHex / RespHexDlrDec submit_resp
        assert_eq!(
            normalize_submit_resp_id("0x001a2b", DlrMsgIdBase::RespHexDlrDec),
            "1A2B"
        );
        assert_eq!(
            normalize_smsc_id("0x001a2b", DlrMsgIdBase::RespDecDlrHex),
            "6699"
        );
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

    #[test]
    fn parse_dlr_utf16be_space_after_colon_compact_dates_and_text_before_stat() {
        // 1. UTF-16BE DLR (data_coding = 8)
        let dlr_text = "id:UTF16-99 sub:001 dlvrd:001 submit date:2612050715 done date:2612050716 stat:DELIVRD err:000 text:Привет";
        let utf16_bytes = crate::coding::encode_text(dlr_text, 8).unwrap();
        let parsed = parse_dlr_with_coding(&utf16_bytes, None, None, None, 8).unwrap();
        assert_eq!(parsed.id, "UTF16-99");
        assert_eq!(parsed.stat, "DELIVRD");
        assert_eq!(parsed.text, "Привет");
        assert!(!parsed.id_from_tlv);

        // 2. Space after colon + submitdate:/donedate: without space/underscore
        let spaced = b"id: 98765 sub: 1 dlvrd: 1 submitdate: 2612050715 donedate: 2612050716 stat: DELIVRD err: 0";
        let p2 = parse_dlr(spaced, None, None, None).unwrap();
        assert_eq!(p2.id, "98765");
        assert_eq!(p2.sub, "001");
        assert_eq!(p2.dlvrd, "001");
        assert_eq!(p2.submit_date, "2612050715");
        assert_eq!(p2.done_date, "2612050716");
        assert_eq!(p2.stat, "DELIVRD");
        assert_eq!(p2.err, "000");

        // 3. `text:` placed BEFORE `stat:` and `err:`
        let mid_text = b"id:MID-1 sub:001 dlvrd:001 submit date:2612050715 done date:2612050716 text:Hello world stat:DELIVRD err:000";
        let p3 = parse_dlr(mid_text, None, None, None).unwrap();
        assert_eq!(p3.id, "MID-1");
        assert_eq!(p3.stat, "DELIVRD");
        assert_eq!(p3.err, "000");
        assert_eq!(p3.text, "Hello world");

        // 4. `receipted_message_id` TLV sets id_from_tlv = true and prevents RespHexDlrDec double-conversion!
        let hex_tlv_body = b"id:4096 stat:DELIVRD";
        let p4 = parse_dlr(hex_tlv_body, None, Some("1000"), Some(2)).unwrap();
        assert!(p4.id_from_tlv);
        assert_eq!(p4.id, "1000");
        // Without double conversion: TLV "1000" stays "1000" (hex), NOT converted from dec 1000 -> "3E8"!
        assert_eq!(
            normalize_parsed_dlr_id(&p4, DlrMsgIdBase::RespHexDlrDec),
            "1000"
        );
        // Body-only decimal "4096" converts to hex "1000" cleanly:
        let p5 = parse_dlr(hex_tlv_body, None, None, None).unwrap();
        assert!(!p5.id_from_tlv);
        assert_eq!(
            normalize_parsed_dlr_id(&p5, DlrMsgIdBase::RespHexDlrDec),
            "1000"
        );
    }

    #[test]
    fn normalize_smsc_id_handles_gt_128_bit_integers_without_overflow_corruption() {
        // 2^128 = 340282366920938463463374607431768211456 = 0x100000000000000000000000000000000
        let dec_2_128 = "340282366920938463463374607431768211456";
        let hex_2_128 = "100000000000000000000000000000000";
        assert_eq!(
            normalize_smsc_id(dec_2_128, DlrMsgIdBase::RespHexDlrDec),
            hex_2_128
        );
        assert_eq!(
            normalize_smsc_id(hex_2_128, DlrMsgIdBase::RespDecDlrHex),
            dec_2_128
        );

        // 160-bit arbitrary integer roundtrip
        let hex_160 = "FEDCBA9876543210FEDCBA9876543210ABCDEF01";
        let dec_160 = normalize_smsc_id(hex_160, DlrMsgIdBase::RespDecDlrHex);
        assert_eq!(
            normalize_smsc_id(&dec_160, DlrMsgIdBase::RespHexDlrDec),
            hex_160
        );
    }
}
