//! Tool 2: SMPP v3.4 / v5.0 PDU Hex Decoder & DLR Parser backed by real `smsg-smpp` and `smsg-sms`.

use serde::{Deserialize, Serialize};
use smsg_core::DlrMsgIdBase;
use smsg_smpp::{
    AnnotatedPdu, AnnotatedTlv, BillingIdentification, CommandStatus, CongestionState,
    NetworkErrorCode, Pdu, PduBody, Tlv, UssdServiceOp, decode_frame_annotated, tlv_tag,
};
use smsg_sms::{
    NationalLanguage, decode_text_with_udh, detect_multipart_with_nli, is_final_dlr_state,
    message_state_to_stat, normalize_smsc_id, parse_dlr, parse_dlr_with_coding,
    stat_to_message_state, udh_body_offset,
};
use std::fmt::Write as _;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecodeSmppHexResult {
    pub total_bytes: usize,
    pub pdu_count: usize,
    pub pdus: Vec<DecodedPduJson>,
    pub input_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecodedPduJson {
    pub pdu_index: usize,
    pub byte_offset: usize,
    pub byte_length: usize,
    pub raw_hex: Vec<String>,
    pub command_id: Option<u32>,
    pub command_id_hex: Option<String>,
    pub command_name: String,
    pub command_status: Option<u32>,
    pub command_status_hex: Option<String>,
    pub status_name: String,
    pub status_description: String,
    pub sequence_number: Option<u32>,
    pub parse_error: Option<String>,
    pub fields: Vec<FieldJson>,
    pub tlvs: Vec<TlvJson>,
    pub short_message_decoded: Option<ShortMessageDecodedJson>,
    pub dlr: Option<DlrJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldJson {
    pub section: String,
    pub name: String,
    pub value: String,
    pub display: String,
    pub offset_start: usize,
    pub offset_end: usize,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlvJson {
    pub tag: u16,
    pub tag_hex: String,
    pub tag_name: String,
    pub length: u16,
    pub value_hex: String,
    pub decoded: String,
    pub offset_start: usize,
    pub offset_end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShortMessageDecodedJson {
    pub source: String,
    pub data_coding: u8,
    pub data_coding_hex: String,
    pub data_coding_name: String,
    pub has_udh: bool,
    pub udh_hex: String,
    pub nli_locking: String,
    pub nli_single: String,
    pub multipart: Option<MultipartInfoJson>,
    pub text: String,
    pub byte_length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultipartInfoJson {
    pub ref_num: u16,
    pub total: u8,
    pub seq: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DlrJson {
    pub id: String,
    pub id_from_tlv: bool,
    pub id_as_dec: Option<String>,
    pub id_as_hex: Option<String>,
    pub sub: String,
    pub dlvrd: String,
    pub submit_date: String,
    pub done_date: String,
    pub stat: String,
    pub err: String,
    pub text: String,
    pub is_terminal: bool,
    pub message_state: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StandaloneDlrResult {
    pub valid: bool,
    pub dlr: Option<DlrJson>,
    pub id_conversion: Option<IdConversionJson>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdConversionJson {
    pub input: String,
    pub as_decimal: Option<String>,
    pub as_hex: Option<String>,
}

/// Decodes one or more concatenated SMPP v3.4/v5.0 PDU hex frames into rich JSON.
pub fn decode_smpp_hex_json(hex_input: &str) -> String {
    let result = decode_smpp_hex(hex_input);
    serde_json::to_string(&result).unwrap_or_else(|e| format!(r#"{{"input_error":"{e}"}}"#))
}

/// Parses standalone SMPP DLR receipt text (and normalizes hex/decimal message IDs).
pub fn parse_dlr_text_json(dlr_text: &str) -> String {
    let result = parse_dlr_text(dlr_text);
    serde_json::to_string(&result).unwrap_or_else(|e| format!(r#"{{"valid":false,"error":"{e}"}}"#))
}

/// Maximum input length accepted by [`decode_smpp_hex`] to prevent browser tab OOM on multi-MB pastes.
pub const MAX_HEX_INPUT_BYTES: usize = 262_144;

/// Maximum input length accepted by [`parse_dlr_text`] to prevent browser tab stalls on huge pastes.
pub const MAX_DLR_INPUT_BYTES: usize = 65_536;

/// Pure-Rust implementation of [`decode_smpp_hex_json`].
pub fn decode_smpp_hex(hex_input: &str) -> DecodeSmppHexResult {
    if hex_input.len() > MAX_HEX_INPUT_BYTES {
        return DecodeSmppHexResult {
            total_bytes: 0,
            pdu_count: 0,
            pdus: Vec::new(),
            input_error: Some(format!(
                "input exceeds maximum size of {MAX_HEX_INPUT_BYTES} bytes ({} bytes provided)",
                hex_input.len()
            )),
        };
    }

    let bytes = match parse_tolerant_hex(hex_input) {
        Ok(b) => b,
        Err(err) => {
            return DecodeSmppHexResult {
                total_bytes: 0,
                pdu_count: 0,
                pdus: Vec::new(),
                input_error: Some(err),
            };
        }
    };

    if bytes.is_empty() {
        return DecodeSmppHexResult {
            total_bytes: 0,
            pdu_count: 0,
            pdus: Vec::new(),
            input_error: None,
        };
    }

    let mut pdus = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        let remaining = &bytes[offset..];
        let pdu_index = pdus.len();

        let (slice, advance) = if remaining.len() >= 4 {
            let declared =
                u32::from_be_bytes([remaining[0], remaining[1], remaining[2], remaining[3]])
                    as usize;
            if declared >= 16 && declared <= remaining.len() {
                (&remaining[..declared], declared)
            } else {
                (remaining, remaining.len())
            }
        } else {
            (remaining, remaining.len())
        };

        let annotated = decode_frame_annotated(slice);
        pdus.push(build_decoded_pdu_json(pdu_index, offset, slice, annotated));
        offset += advance;
    }

    let pdu_count = pdus.len();
    DecodeSmppHexResult {
        total_bytes: bytes.len(),
        pdu_count,
        pdus,
        input_error: None,
    }
}

/// Pure-Rust implementation of [`parse_dlr_text_json`].
pub fn parse_dlr_text(dlr_text: &str) -> StandaloneDlrResult {
    if dlr_text.len() > MAX_DLR_INPUT_BYTES {
        return StandaloneDlrResult {
            valid: false,
            dlr: None,
            id_conversion: None,
            error: Some(format!(
                "input exceeds maximum size of {MAX_DLR_INPUT_BYTES} bytes ({} bytes provided)",
                dlr_text.len()
            )),
        };
    }
    let trimmed = dlr_text.trim();
    if trimmed.is_empty() {
        return StandaloneDlrResult {
            valid: false,
            dlr: None,
            id_conversion: None,
            error: Some("Input is empty".to_owned()),
        };
    }

    if let Some(parsed) = parse_dlr(trimmed.as_bytes(), None, None, None) {
        let dlr = build_dlr_json(parsed);
        let id_conversion = Some(IdConversionJson {
            input: dlr.id.clone(),
            as_decimal: dlr.id_as_dec.clone(),
            as_hex: dlr.id_as_hex.clone(),
        });
        StandaloneDlrResult {
            valid: true,
            dlr: Some(dlr),
            id_conversion,
            error: None,
        }
    } else {
        // Even if it's not a full DLR string, check if the user pasted a bare message ID to convert.
        let as_dec = convert_id_to_dec(trimmed);
        let as_hex = convert_id_to_hex(trimmed);
        let id_conversion = if as_dec.is_some() || as_hex.is_some() {
            Some(IdConversionJson {
                input: trimmed.to_owned(),
                as_decimal: as_dec,
                as_hex,
            })
        } else {
            None
        };
        StandaloneDlrResult {
            valid: false,
            dlr: None,
            id_conversion,
            error: Some(
                "Could not parse SMPP DLR receipt (requires at least 'id:' and 'stat:' fields)."
                    .to_owned(),
            ),
        }
    }
}

/// Tolerantly parses raw hex, `0x`-prefixed hex, colon/dash-separated hex, or Wireshark / `hexdump -C`
/// hex dumps (automatically stripping line offsets and trailing ASCII columns).
pub fn parse_tolerant_hex(input: &str) -> Result<Vec<u8>, String> {
    let mut hex_chars = String::with_capacity(input.len());

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // Strip leading Wireshark / tcpdump / xxd offset prefix if present:
        // e.g. "0000   00 00 00 3d ...   ...=..." or "00000010: 00 05 ... |..|"
        let body = strip_hexdump_line_framing(line);

        let mut chars = body.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '0' && matches!(chars.peek(), Some('x' | 'X')) {
                chars.next();
                continue;
            }
            if ch.is_ascii_hexdigit() {
                hex_chars.push(ch);
            } else if matches!(
                ch,
                ' ' | '\t' | '\r' | ':' | '-' | ',' | ';' | '[' | ']' | '"' | '\'' | '\\'
            ) {
                continue;
            } else {
                return Err(format!(
                    "unexpected character '{ch}' in hex input (expected 0-9, a-f, A-F, whitespace, or Wireshark hex dump)"
                ));
            }
        }
    }

    if !hex_chars.len().is_multiple_of(2) {
        return Err(format!(
            "odd number of hex digits ({}): each byte requires 2 hex characters",
            hex_chars.len()
        ));
    }

    let mut bytes = Vec::with_capacity(hex_chars.len() / 2);
    let (pairs, _) = hex_chars.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex digit".to_owned())?;
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

fn strip_hexdump_line_framing(line: &str) -> &str {
    // Detect `hexdump -C` / Wireshark offset prefix: 4..=8 hex digits followed by `:` or 2+ spaces.
    let bytes = line.as_bytes();
    let hex_prefix_len = bytes.iter().take_while(|b| b.is_ascii_hexdigit()).count();

    let after_offset = if (4..=8).contains(&hex_prefix_len) {
        let rest = &line[hex_prefix_len..];
        if let Some(r) = rest.strip_prefix(':') {
            if r.starts_with(' ') || r.starts_with('\t') {
                Some(r.trim_start())
            } else {
                None
            }
        } else if rest.starts_with("  ") || rest.starts_with('\t') {
            let trimmed = rest.trim_start();
            // Only treat a colon-less 4..=8 hex prefix as a Wireshark/`hexdump -C` offset when
            // the remainder begins with byte-grouped 2-char hex tokens (e.g. `00 00 00 10 ...`),
            // avoiding false positives on 2- or 4-byte grouped hex without offsets
            // (e.g. `00000010  00000015  00000000  00000001`).
            let first_tok_len = trimmed
                .as_bytes()
                .iter()
                .take_while(|b| !b.is_ascii_whitespace())
                .count();
            let first_tok = &trimmed[..first_tok_len];
            if first_tok_len == 2 && first_tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some(trimmed)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let Some(content) = after_offset else {
        return line;
    };

    // Strip trailing ASCII column in Wireshark (`  ...ascii...`) or `hexdump -C` (`|...ascii...|`).
    let without_pipe = content.split('|').next().unwrap_or(content);

    // In Wireshark hex dumps, hex bytes are separated by single spaces (with an optional 2-space
    // midpoint split after 8 bytes), followed by 2+ spaces and the ASCII sidebar.
    // Collect valid hex tokens until we hit a non-hex token or 3+ spaces.
    if let Some(idx) = find_ascii_sidebar_start(without_pipe) {
        &without_pipe[..idx]
    } else {
        without_pipe
    }
}

fn find_ascii_sidebar_start(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut seen_hex_tokens = 0usize;

    while i < bytes.len() {
        let ws_start = i;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let ws_len = i - ws_start;
        if i >= bytes.len() {
            break;
        }

        // 3+ consecutive spaces after hex bytes signals the start of the ASCII column.
        if seen_hex_tokens > 0 && ws_len >= 3 {
            return Some(ws_start);
        }

        let tok_start = i;
        while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' {
            i += 1;
        }
        let tok = &s[tok_start..i];
        let is_hex_byte_token =
            (tok.len() == 2 || tok.len() == 4) && tok.bytes().all(|b| b.is_ascii_hexdigit());

        if is_hex_byte_token {
            seen_hex_tokens += 1;
            // After 16 hex bytes on a standard dump line, anything trailing is ASCII sidebar.
            if seen_hex_tokens == 16 && i < bytes.len() {
                return Some(i);
            }
        } else if seen_hex_tokens > 0 {
            return Some(ws_start);
        }
    }

    None
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_decoded_pdu_json(
    pdu_index: usize,
    byte_offset: usize,
    raw: &[u8],
    annotated: AnnotatedPdu,
) -> DecodedPduJson {
    let raw_hex: Vec<String> = raw.iter().map(|b| format!("{b:02X}")).collect();

    let (command_id, command_id_hex, command_name) = match annotated.command_id {
        Some(id) => (
            Some(id.as_u32()),
            Some(format!("0x{:08X}", id.as_u32())),
            id.to_string(),
        ),
        None => (None, None, "unknown".to_owned()),
    };

    let (command_status, command_status_hex, status_name, status_description) =
        match annotated.command_status {
            Some(st) => (
                Some(st.as_u32()),
                Some(format!("0x{:08X}", st.as_u32())),
                st.to_string(),
                status_description(st).to_owned(),
            ),
            None => (
                None,
                None,
                "UNKNOWN".to_owned(),
                "Incomplete header".to_owned(),
            ),
        };

    // Determine data_coding & esm_class for TLV `message_payload` decoding.
    let (pdu_dc, pdu_esm) = extract_pdu_dc_esm(annotated.pdu.as_ref());

    let mut fields: Vec<FieldJson> = annotated
        .fields
        .into_iter()
        .map(|f| FieldJson {
            section: f.section.as_str().to_owned(),
            name: f.name,
            value: f.value,
            display: f.display,
            offset_start: f.offset_start,
            offset_end: f.offset_end,
            description: f.description,
        })
        .collect();

    let mut tlvs = Vec::with_capacity(annotated.tlvs.len());
    for atlv in annotated.tlvs {
        let tlv_json = annotate_tlv_json(&atlv, pdu_dc, pdu_esm);
        fields.push(FieldJson {
            section: "tlv".to_owned(),
            name: format!("tlv:{} ({})", tlv_json.tag_name, tlv_json.tag_hex),
            value: tlv_json.value_hex.clone(),
            display: tlv_json.decoded.clone(),
            offset_start: tlv_json.offset_start,
            offset_end: tlv_json.offset_end,
            description: format!(
                "Optional parameter {} (tag {}, {} byte value)",
                tlv_json.tag_name, tlv_json.tag_hex, tlv_json.length
            ),
        });
        tlvs.push(tlv_json);
    }

    // Keep fields strictly ordered by offset_start so hover mapping is clean.
    fields.sort_by_key(|f| (f.offset_start, f.offset_end));

    let short_message_decoded = annotated.pdu.as_ref().and_then(decode_short_message_info);
    let dlr = annotated.pdu.as_ref().and_then(extract_dlr_from_pdu);

    DecodedPduJson {
        pdu_index,
        byte_offset,
        byte_length: raw.len(),
        raw_hex,
        command_id,
        command_id_hex,
        command_name,
        command_status,
        command_status_hex,
        status_name,
        status_description,
        sequence_number: annotated.sequence_number,
        parse_error: annotated.parse_error,
        fields,
        tlvs,
        short_message_decoded,
        dlr,
    }
}

fn extract_pdu_dc_esm(pdu: Option<&Pdu>) -> (u8, u8) {
    match pdu.map(|p| &p.body) {
        Some(PduBody::SubmitSm(b)) => (b.data_coding, b.esm_class),
        Some(PduBody::DeliverSm(b)) => (b.data_coding, b.esm_class),
        Some(PduBody::DataSm(b)) => (b.data_coding, b.esm_class),
        Some(PduBody::SubmitMulti(b)) => (b.data_coding, b.esm_class),
        _ => (0, 0),
    }
}

fn decode_short_message_info(pdu: &Pdu) -> Option<ShortMessageDecodedJson> {
    let (short_msg, payload_tlv, data_coding, esm_class, sar) = match &pdu.body {
        PduBody::SubmitSm(b) => (
            b.short_message.as_ref(),
            pdu.find_tlv(tlv_tag::MESSAGE_PAYLOAD)
                .map(|t| t.value.as_ref()),
            b.data_coding,
            b.esm_class,
            extract_sar_tuple(pdu),
        ),
        PduBody::DeliverSm(b) => (
            b.short_message.as_ref(),
            pdu.find_tlv(tlv_tag::MESSAGE_PAYLOAD)
                .map(|t| t.value.as_ref()),
            b.data_coding,
            b.esm_class,
            extract_sar_tuple(pdu),
        ),
        PduBody::DataSm(b) => (
            &[][..],
            pdu.find_tlv(tlv_tag::MESSAGE_PAYLOAD)
                .map(|t| t.value.as_ref()),
            b.data_coding,
            b.esm_class,
            extract_sar_tuple(pdu),
        ),
        PduBody::ReplaceSm(b) => (b.short_message.as_ref(), None, 0, 0, None),
        PduBody::SubmitMulti(b) => (
            b.short_message.as_ref(),
            pdu.find_tlv(tlv_tag::MESSAGE_PAYLOAD)
                .map(|t| t.value.as_ref()),
            b.data_coding,
            b.esm_class,
            extract_sar_tuple(pdu),
        ),
        _ => return None,
    };

    let (source, bytes) = if !short_msg.is_empty() {
        ("short_message", short_msg)
    } else if let Some(pl) = payload_tlv
        && !pl.is_empty()
    {
        ("message_payload_tlv", pl)
    } else {
        return None;
    };

    let udh_end = udh_body_offset(esm_class, bytes);
    let has_udh = udh_end > 0;
    let udh_hex = if has_udh {
        bytes_to_hex_spaced(&bytes[..udh_end])
    } else {
        String::new()
    };

    let (mp, nli) = detect_multipart_with_nli(esm_class, data_coding, bytes, sar);
    let text = decode_text_with_udh(bytes, data_coding, esm_class);

    Some(ShortMessageDecodedJson {
        source: source.to_owned(),
        data_coding,
        data_coding_hex: format!("0x{data_coding:02X}"),
        data_coding_name: data_coding_name(data_coding).to_owned(),
        has_udh,
        udh_hex,
        nli_locking: nli_name(nli.locking).to_owned(),
        nli_single: nli_name(nli.single).to_owned(),
        multipart: mp.map(|m| MultipartInfoJson {
            ref_num: m.ref_num,
            total: m.total,
            seq: m.seq,
        }),
        text,
        byte_length: bytes.len(),
    })
}

fn extract_sar_tuple(pdu: &Pdu) -> Option<(u16, u8, u8)> {
    let ref_num = pdu
        .find_tlv(tlv_tag::SAR_MSG_REF_NUM)
        .and_then(Tlv::as_u16)?;
    let total = pdu
        .find_tlv(tlv_tag::SAR_TOTAL_SEGMENTS)
        .and_then(Tlv::as_u8)?;
    let seq = pdu
        .find_tlv(tlv_tag::SAR_SEGMENT_SEQNUM)
        .and_then(Tlv::as_u8)?;
    Some((ref_num, total, seq))
}

fn extract_dlr_from_pdu(pdu: &Pdu) -> Option<DlrJson> {
    let (short_msg, data_coding, is_dlr_flag) = match &pdu.body {
        PduBody::DeliverSm(b) => (
            b.short_message.as_ref(),
            b.data_coding,
            b.is_delivery_receipt(),
        ),
        PduBody::DataSm(b) => (&[][..], b.data_coding, b.is_delivery_receipt()),
        _ => return None,
    };

    let msg_payload = pdu
        .find_tlv(tlv_tag::MESSAGE_PAYLOAD)
        .map(|t| t.value.as_ref());
    let receipted_id = pdu.receipted_message_id();
    let msg_state = pdu.message_state();

    // Parse if esm_class marks a DLR OR if receipt text/TLVs parse cleanly as a DLR.
    let parsed = parse_dlr_with_coding(
        short_msg,
        msg_payload,
        receipted_id.as_deref(),
        msg_state,
        data_coding,
    )?;

    if !is_dlr_flag && receipted_id.is_none() && msg_state.is_none() {
        // Still allow auto-detection when a carrier omits esm_class 0x04 but sends a real DLR body.
        return Some(build_dlr_json(parsed));
    }
    Some(build_dlr_json(parsed))
}

fn build_dlr_json(parsed: smsg_sms::ParsedDlr) -> DlrJson {
    let id = parsed.id.to_string();
    let id_as_dec = convert_id_to_dec(&id);
    let id_as_hex = convert_id_to_hex(&id);
    let stat = parsed.stat.to_string();
    let is_terminal = is_final_dlr_state(&stat);
    let message_state = stat_to_message_state(&stat);

    DlrJson {
        id,
        id_from_tlv: parsed.id_from_tlv,
        id_as_dec,
        id_as_hex,
        sub: parsed.sub.to_string(),
        dlvrd: parsed.dlvrd.to_string(),
        submit_date: parsed.submit_date.to_string(),
        done_date: parsed.done_date.to_string(),
        stat,
        err: parsed.err.to_string(),
        text: parsed.text.to_string(),
        is_terminal,
        message_state,
    }
}

fn convert_id_to_dec(id: &str) -> Option<String> {
    let trimmed = id.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if !stripped.is_empty()
        && stripped.bytes().all(|b| b.is_ascii_hexdigit())
        && stripped.trim_start_matches('0').len() <= smsg_sms::MAX_NUMERIC_ID_DIGITS
    {
        Some(normalize_smsc_id(trimmed, DlrMsgIdBase::RespDecDlrHex).to_string())
    } else {
        None
    }
}

fn convert_id_to_hex(id: &str) -> Option<String> {
    let trimmed = id.trim();
    if !trimmed.is_empty()
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && trimmed.trim_start_matches('0').len() <= smsg_sms::MAX_NUMERIC_ID_DIGITS
    {
        Some(normalize_smsc_id(trimmed, DlrMsgIdBase::RespHexDlrDec).to_string())
    } else {
        None
    }
}

fn annotate_tlv_json(atlv: &AnnotatedTlv, pdu_dc: u8, pdu_esm: u8) -> TlvJson {
    let tlv = Tlv {
        tag: atlv.tag,
        value: atlv.value.clone(),
    };
    let tag_name = tlv_tag_name(atlv.tag).to_owned();
    let decoded = decode_tlv_value(&tlv, pdu_dc, pdu_esm);
    TlvJson {
        tag: atlv.tag,
        tag_hex: format!("0x{:04X}", atlv.tag),
        tag_name,
        length: atlv.length,
        value_hex: bytes_to_hex_spaced(&atlv.value),
        decoded,
        offset_start: atlv.offset_start,
        offset_end: atlv.offset_end,
    }
}

fn tlv_tag_name(tag: u16) -> &'static str {
    match tag {
        tlv_tag::DEST_ADDR_SUBUNIT => "dest_addr_subunit",
        tlv_tag::DEST_NETWORK_TYPE => "dest_network_type",
        tlv_tag::DEST_BEARER_TYPE => "dest_bearer_type",
        tlv_tag::DEST_TELEMATICS_ID => "dest_telematics_id",
        tlv_tag::SOURCE_ADDR_SUBUNIT => "source_addr_subunit",
        tlv_tag::SOURCE_NETWORK_TYPE => "source_network_type",
        tlv_tag::SOURCE_BEARER_TYPE => "source_bearer_type",
        tlv_tag::SOURCE_TELEMATICS_ID => "source_telematics_id",
        tlv_tag::QOS_TIME_TO_LIVE => "qos_time_to_live",
        tlv_tag::PAYLOAD_TYPE => "payload_type",
        tlv_tag::ADDITIONAL_STATUS_INFO_TEXT => "additional_status_info_text",
        tlv_tag::RECEIPTED_MESSAGE_ID => "receipted_message_id",
        tlv_tag::MS_MSG_WAIT_FACILITIES => "ms_msg_wait_facilities",
        tlv_tag::PRIVACY_INDICATOR => "privacy_indicator",
        tlv_tag::SOURCE_SUBADDRESS => "source_subaddress",
        tlv_tag::DEST_SUBADDRESS => "dest_subaddress",
        tlv_tag::USER_MESSAGE_REFERENCE => "user_message_reference",
        tlv_tag::USER_RESPONSE_CODE => "user_response_code",
        tlv_tag::SOURCE_PORT => "source_port",
        tlv_tag::DESTINATION_PORT => "destination_port",
        tlv_tag::SAR_MSG_REF_NUM => "sar_msg_ref_num",
        tlv_tag::LANGUAGE_INDICATOR => "language_indicator",
        tlv_tag::SAR_TOTAL_SEGMENTS => "sar_total_segments",
        tlv_tag::SAR_SEGMENT_SEQNUM => "sar_segment_seqnum",
        tlv_tag::SC_INTERFACE_VERSION => "sc_interface_version",
        tlv_tag::CALLBACK_NUM_PRES_IND => "callback_num_pres_ind",
        tlv_tag::CALLBACK_NUM_ATAG => "callback_num_atag",
        tlv_tag::NUMBER_OF_MESSAGES => "number_of_messages",
        tlv_tag::CALLBACK_NUM => "callback_num",
        tlv_tag::DPF_RESULT => "dpf_result",
        tlv_tag::SET_DPF => "set_dpf",
        tlv_tag::MS_AVAILABILITY_STATUS => "ms_availability_status",
        tlv_tag::NETWORK_ERROR_CODE => "network_error_code",
        tlv_tag::MESSAGE_PAYLOAD => "message_payload",
        tlv_tag::DELIVERY_FAILURE_REASON => "delivery_failure_reason",
        tlv_tag::MORE_MESSAGES_TO_SEND => "more_messages_to_send",
        tlv_tag::MESSAGE_STATE => "message_state",
        tlv_tag::CONGESTION_STATE => "congestion_state",
        tlv_tag::USSD_SERVICE_OP => "ussd_service_op",
        tlv_tag::BROADCAST_CHANNEL_INDICATOR => "broadcast_channel_indicator",
        tlv_tag::BROADCAST_CONTENT_TYPE => "broadcast_content_type",
        tlv_tag::BROADCAST_CONTENT_TYPE_INFO => "broadcast_content_type_info",
        tlv_tag::BROADCAST_MESSAGE_CLASS => "broadcast_message_class",
        tlv_tag::BROADCAST_REP_NUM => "broadcast_rep_num",
        tlv_tag::BROADCAST_FREQUENCY_INTERVAL => "broadcast_frequency_interval",
        tlv_tag::BROADCAST_AREA_IDENTIFIER => "broadcast_area_identifier",
        tlv_tag::BROADCAST_ERROR_STATUS => "broadcast_error_status",
        tlv_tag::BROADCAST_AREA_SUCCESS => "broadcast_area_success",
        tlv_tag::BROADCAST_END_TIME => "broadcast_end_time",
        tlv_tag::BROADCAST_SERVICE_GROUP => "broadcast_service_group",
        tlv_tag::BILLING_IDENTIFICATION => "billing_identification",
        tlv_tag::SOURCE_NETWORK_ID => "source_network_id",
        tlv_tag::DEST_NETWORK_ID => "dest_network_id",
        tlv_tag::SOURCE_NODE_ID => "source_node_id",
        tlv_tag::DEST_NODE_ID => "dest_node_id",
        tlv_tag::DEST_ADDR_NP_RESOLUTION => "dest_addr_np_resolution",
        tlv_tag::DEST_ADDR_NP_INFORMATION => "dest_addr_np_information",
        tlv_tag::DEST_ADDR_NP_COUNTRY => "dest_addr_np_country",
        tlv_tag::DISPLAY_TIME => "display_time",
        tlv_tag::SMS_SIGNAL => "sms_signal",
        tlv_tag::MS_VALIDITY => "ms_validity",
        tlv_tag::ALERT_ON_MESSAGE_DELIVERY => "alert_on_message_delivery",
        tlv_tag::ITS_REPLY_TYPE => "its_reply_type",
        tlv_tag::ITS_SESSION_INFO => "its_session_info",
        // India TRAI DLT vendor-specific tags (0x1400..=0x1403)
        0x1400 => "dlt_pe_id (TRAI Principal Entity ID)",
        0x1401 => "dlt_template_id (TRAI Content Template ID)",
        0x1402 => "dlt_telemarketer_id (TRAI Telemarketer ID)",
        0x1403 => "dlt_hash_id (TRAI PE-TM Chain Hash)",
        t if tlv_tag::is_vendor_specific(t) => "vendor_specific",
        _ => "unknown_tlv",
    }
}

fn decode_tlv_value(tlv: &Tlv, pdu_dc: u8, pdu_esm: u8) -> String {
    match tlv.tag {
        tlv_tag::RECEIPTED_MESSAGE_ID
        | tlv_tag::ADDITIONAL_STATUS_INFO_TEXT
        | tlv_tag::SOURCE_NETWORK_ID
        | tlv_tag::DEST_NETWORK_ID => format!("\"{}\"", tlv.as_c_str_lossy()),
        0x1400..=0x1403 => format!("\"{}\"", tlv.as_c_str_lossy()),
        tlv_tag::MESSAGE_PAYLOAD => {
            let text = decode_text_with_udh(&tlv.value, pdu_dc, pdu_esm);
            format!("\"{text}\" ({} bytes)", tlv.value.len())
        }
        tlv_tag::MESSAGE_STATE => match tlv.as_u8() {
            Some(v) => format!("{v} ({})", message_state_to_stat(v).unwrap_or("RESERVED")),
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::SAR_MSG_REF_NUM
        | tlv_tag::USER_MESSAGE_REFERENCE
        | tlv_tag::SOURCE_PORT
        | tlv_tag::DESTINATION_PORT => match tlv.as_u16() {
            Some(v) => format!("{v} (0x{v:04X})"),
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::SAR_TOTAL_SEGMENTS | tlv_tag::SAR_SEGMENT_SEQNUM => match tlv.as_u8() {
            Some(v) => format!("{v}"),
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::SC_INTERFACE_VERSION => match tlv.as_u8() {
            Some(0x33) => "0x33 (SMPP v3.3)".to_owned(),
            Some(0x34) => "0x34 (SMPP v3.4)".to_owned(),
            Some(0x50) => "0x50 (SMPP v5.0)".to_owned(),
            Some(v) => format!("0x{v:02X}"),
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::MORE_MESSAGES_TO_SEND => match tlv.as_u8() {
            Some(0) => "0 (No more messages)".to_owned(),
            Some(1) => "1 (More messages to follow)".to_owned(),
            Some(v) => format!("{v}"),
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::CONGESTION_STATE => match CongestionState::from_tlv(tlv) {
            Some(c) => {
                let band = if c.is_idle() {
                    "Idle"
                } else if c.is_optimum() {
                    "Optimum"
                } else {
                    "Congested"
                };
                format!("{}% ({band})", c.value)
            }
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::USSD_SERVICE_OP => match UssdServiceOp::from_tlv(tlv) {
            Some(op) => {
                let name = match op {
                    UssdServiceOp::PssdInd => "PSSD Indication",
                    UssdServiceOp::PssrInd => "PSSR Indication",
                    UssdServiceOp::UssrReq => "USSR Request",
                    UssdServiceOp::UssnReq => "USSN Request",
                    UssdServiceOp::PssdResp => "PSSD Response",
                    UssdServiceOp::PssrResp => "PSSR Response",
                    UssdServiceOp::UssrConf => "USSR Confirm",
                    UssdServiceOp::UssnConf => "USSN Confirm",
                    UssdServiceOp::Other(_) => "Vendor / Reserved USSD Op",
                };
                format!("0x{:02X} ({name})", op.as_u8())
            }
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::ITS_SESSION_INFO if tlv.value.len() == 2 => {
            let session_num = tlv.value[0];
            let seq_num = tlv.value[1] >> 1;
            let end_of_session = (tlv.value[1] & 0x01) != 0;
            format!("session={session_num}, seq={seq_num}, end_of_session={end_of_session}")
        }
        tlv_tag::NETWORK_ERROR_CODE => match NetworkErrorCode::from_tlv(tlv) {
            Some(nec) => {
                let net_type = match nec.network_type() {
                    Some(1) => "ANSI-136",
                    Some(2) => "IS-95",
                    Some(3) => "GSM",
                    Some(4) => "ANSI-136 Reserved",
                    Some(6) => "IS-41",
                    Some(7) => "SMPP v5.0",
                    Some(v) => {
                        return format!("network_type={v}, raw={}", bytes_to_hex_spaced(&nec.raw));
                    }
                    None => return "(empty)".to_owned(),
                };
                match nec.error_code_u16() {
                    Some(code) => format!("{net_type}, error_code=0x{code:04X} ({code})"),
                    None => format!("{net_type}, raw={}", bytes_to_hex_spaced(&nec.raw)),
                }
            }
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::DELIVERY_FAILURE_REASON => match tlv.as_u8() {
            Some(0) => "0 (Destination Unavailable)".to_owned(),
            Some(1) => "1 (Destination Address Invalid)".to_owned(),
            Some(2) => "2 (Permanent Network Error)".to_owned(),
            Some(3) => "3 (Temporary Network Error)".to_owned(),
            Some(v) => format!("{v}"),
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::BILLING_IDENTIFICATION => match BillingIdentification::from_tlv(tlv) {
            Some(bi) => format!(
                "format=0x{:02X}, data={}",
                bi.format_code,
                bytes_to_hex_spaced(&bi.data)
            ),
            None => bytes_to_hex_spaced(&tlv.value),
        },
        tlv_tag::QOS_TIME_TO_LIVE => match tlv.as_u32() {
            Some(secs) => format!("{secs} seconds"),
            None => bytes_to_hex_spaced(&tlv.value),
        },
        _ => {
            if let Some(v) = tlv.as_u8() {
                format!("{v} (0x{v:02X})")
            } else if let Some(v) = tlv.as_u16() {
                format!("{v} (0x{v:04X})")
            } else if let Some(v) = tlv.as_u32() {
                format!("{v} (0x{v:08X})")
            } else if !tlv.value.is_empty()
                && tlv
                    .value
                    .iter()
                    .take(
                        tlv.value
                            .len()
                            .saturating_sub(usize::from(tlv.value.last() == Some(&0))),
                    )
                    .all(|&b| (0x20..=0x7E).contains(&b))
            {
                format!("\"{}\"", tlv.as_c_str_lossy())
            } else {
                bytes_to_hex_spaced(&tlv.value)
            }
        }
    }
}

fn status_description(status: CommandStatus) -> &'static str {
    match status {
        CommandStatus::EsmeRok => "No error — command succeeded",
        CommandStatus::EsmeRinvmsglen => "Invalid short_message length",
        CommandStatus::EsmeRinvcmdlen => "Invalid PDU command_length",
        CommandStatus::EsmeRinvcmdid => "Invalid or unsupported command_id",
        CommandStatus::EsmeRinvbndsts => "Incorrect bind status for this command",
        CommandStatus::EsmeRalybnd => "ESME is already in bound state",
        CommandStatus::EsmeRinvprtflg => "Invalid priority_flag",
        CommandStatus::EsmeRinvregdlvflg => "Invalid registered_delivery flag",
        CommandStatus::EsmeRsyserr => "SMSC system error (retryable)",
        CommandStatus::EsmeRinvsrcadr => "Invalid source address (Sender ID / TON / NPI)",
        CommandStatus::EsmeRinvdstadr => "Invalid destination address (MSISDN / TON / NPI)",
        CommandStatus::EsmeRinvmsgid => "Invalid message_id",
        CommandStatus::EsmeRbindfail => "Bind failed",
        CommandStatus::EsmeRinvpaswd => "Invalid password",
        CommandStatus::EsmeRinvsysid => "Invalid system_id",
        CommandStatus::EsmeRcancelfail => "cancel_sm failed",
        CommandStatus::EsmeRreplacefail => "replace_sm failed",
        CommandStatus::EsmeRmsgqful => "SMSC message queue full (retryable)",
        CommandStatus::EsmeRinvsertyp => "Invalid service_type",
        CommandStatus::EsmeRinvnumdests => "Invalid number_of_dests",
        CommandStatus::EsmeRinvdlname => "Invalid distribution list name",
        CommandStatus::EsmeRinvdestflag => "Invalid dest_flag in submit_multi",
        CommandStatus::EsmeRinvsubrep => "Invalid submit with replace request",
        CommandStatus::EsmeRinvesmclass => "Invalid esm_class field",
        CommandStatus::EsmeRcntsubdl => "Cannot submit to distribution list",
        CommandStatus::EsmeRsubmitfail => "submit_sm / submit_multi failed",
        CommandStatus::EsmeRinvsrcton => "Invalid source_addr_ton",
        CommandStatus::EsmeRinvsrcnpi => "Invalid source_addr_npi",
        CommandStatus::EsmeRinvdstton => "Invalid dest_addr_ton",
        CommandStatus::EsmeRinvdstnpi => "Invalid dest_addr_npi",
        CommandStatus::EsmeRinvsystyp => "Invalid system_type",
        CommandStatus::EsmeRinvrepflag => "Invalid replace_if_present_flag",
        CommandStatus::EsmeRinvnummsgs => "Invalid number of messages",
        CommandStatus::EsmeRthrottled => "Throttling error — ESME exceeded TPS limit (retryable)",
        CommandStatus::EsmeRinvsched => "Invalid schedule_delivery_time",
        CommandStatus::EsmeRinvexpiry => "Invalid validity_period",
        CommandStatus::EsmeRinvdftmsgid => "Invalid sm_default_msg_id",
        CommandStatus::EsmeRxTAppn => "ESME receiver temporary app error (retryable)",
        CommandStatus::EsmeRxPAppn => "ESME receiver permanent app error",
        CommandStatus::EsmeRxRAppn => "ESME receiver reject message error",
        CommandStatus::EsmeRqueryfail => "query_sm failed",
        CommandStatus::EsmeRinvoptparstream => "Malformed optional TLV parameter stream",
        CommandStatus::EsmeRoptparnotallwd => "Optional TLV parameter not allowed by carrier",
        CommandStatus::EsmeRinvparlen => "Invalid TLV parameter length",
        CommandStatus::EsmeRmissingoptparam => "Expected optional TLV parameter missing",
        CommandStatus::EsmeRinvoptparamval => "Invalid optional TLV parameter value",
        CommandStatus::EsmeRdeliveryfailure => "Delivery failure (data_sm_resp)",
        CommandStatus::EsmeRunknownerr => "Unknown error",
        CommandStatus::Other(_) => "Vendor-specific or extended SMPP error code",
    }
}

const fn data_coding_name(dc: u8) -> &'static str {
    match dc {
        0x00 => "GSM-7 (SMSC Default)",
        0x01 => "IA5 / ASCII",
        0x02 | 0x04 => "8-bit Binary",
        0x03 => "ISO-8859-1 (Latin-1)",
        0x05 | 0x09 => "Shift_JIS",
        0x06 => "ISO-8859-5 (Cyrillic)",
        0x07 => "ISO-8859-8 (Hebrew)",
        0x08 => "UCS-2 (UTF-16BE)",
        0x0A => "ISO-2022-JP",
        0x0D => "EUC-JP",
        0x0E => "EUC-KR",
        0x10 | 0xF0 => "Flash GSM-7 (Class 0)",
        0x14 | 0xF4 => "Flash 8-bit Binary (Class 0)",
        0x18 => "Flash UCS-2 (Class 0)",
        0xF5 => "WAP Push 8-bit (Class 1)",
        0xF6 => "SIM Data Download (Class 2)",
        _ => "Custom / Message Class",
    }
}

const fn nli_name(lang: NationalLanguage) -> &'static str {
    match lang {
        NationalLanguage::Default => "Default",
        NationalLanguage::Turkish => "Turkish",
        NationalLanguage::Spanish => "Spanish",
        NationalLanguage::Portuguese => "Portuguese",
    }
}

fn bytes_to_hex_spaced(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(3));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Bytes, BytesMut};
    use smsg_smpp::{DeliverSm, SubmitSm, encode_frame};

    #[test]
    fn decodes_submit_sm_with_exact_offsets_and_tlvs() {
        let pdu = Pdu::submit_sm(
            42,
            SubmitSm {
                source_addr_ton: 5,
                source_addr_npi: 0,
                source_addr: "ACME".into(),
                dest_addr_ton: 1,
                dest_addr_npi: 1,
                destination_addr: "628123456789".into(),
                esm_class: 0x03,
                data_coding: 0x00,
                short_message: Bytes::from_static(b"Hello SMPP!"),
                tlvs: vec![
                    Tlv::u16(tlv_tag::SAR_MSG_REF_NUM, 0x0007),
                    Tlv::u8(tlv_tag::SAR_TOTAL_SEGMENTS, 2),
                    Tlv::u8(tlv_tag::SAR_SEGMENT_SEQNUM, 1),
                    Tlv::c_octet_string(0x1400, b"1101123456789"),
                    Tlv::u8(tlv_tag::USSD_SERVICE_OP, 0x02),
                ],
                ..Default::default()
            },
        );
        let mut wire = BytesMut::new();
        encode_frame(&pdu, &mut wire).unwrap();

        let hex = bytes_to_hex_spaced(&wire);
        let res = decode_smpp_hex(&hex);
        assert!(res.input_error.is_none());
        assert_eq!(res.pdu_count, 1);
        let d = &res.pdus[0];
        assert!(d.parse_error.is_none());
        assert_eq!(d.command_name, "submit_sm");
        assert_eq!(d.sequence_number, Some(42));
        assert_eq!(d.byte_length, wire.len());
        assert_eq!(d.raw_hex.len(), wire.len());
        assert_eq!(d.tlvs.len(), 5);
        assert_eq!(d.tlvs[0].tag_name, "sar_msg_ref_num");
        assert_eq!(d.tlvs[3].tag_hex, "0x1400");
        assert!(d.tlvs[3].decoded.contains("1101123456789"));
        assert_eq!(d.tlvs[4].tag_name, "ussd_service_op");
        assert!(d.tlvs[4].decoded.contains("USSR Request"));

        // Verify byte offsets cover the entire PDU contiguously from 0..wire.len()
        assert_eq!(d.fields.first().unwrap().offset_start, 0);
        assert_eq!(d.fields.last().unwrap().offset_end, wire.len());
        for pair in d.fields.windows(2) {
            assert_eq!(pair[0].offset_end, pair[1].offset_start);
        }

        let sm = d.short_message_decoded.as_ref().unwrap();
        assert_eq!(sm.text, "Hello SMPP!");
        assert_eq!(sm.multipart.as_ref().unwrap().ref_num, 7);
    }

    #[test]
    fn decodes_wireshark_dump_and_concatenated_pdus_and_dlr() {
        let enquire = Pdu::enquire_link(1);
        let deliver_dlr = Pdu::deliver_sm(
            2,
            DeliverSm {
                source_addr_ton: 1,
                source_addr_npi: 1,
                source_addr: "628123456789".into(),
                dest_addr_ton: 5,
                dest_addr_npi: 0,
                destination_addr: "ACME".into(),
                esm_class: 0x04,
                data_coding: 0x00,
                short_message: Bytes::from_static(
                    b"id:6699 sub:001 dlvrd:001 submit date:2612050715 done date:2612050716 stat:DELIVRD err:000 text:OTP 1234",
                ),
                tlvs: vec![
                    Tlv::c_octet_string(tlv_tag::RECEIPTED_MESSAGE_ID, b"1A2B"),
                    Tlv::u8(tlv_tag::MESSAGE_STATE, 2),
                ],
                ..Default::default()
            },
        );
        let mut wire = BytesMut::new();
        encode_frame(&enquire, &mut wire).unwrap();
        encode_frame(&deliver_dlr, &mut wire).unwrap();

        // Format as Wireshark hex dump with offsets and ASCII sidebar
        let mut dump = String::new();
        for (row, chunk) in wire.chunks(16).enumerate() {
            let _ = write!(dump, "{:04x}   ", row * 16);
            for b in chunk {
                let _ = write!(dump, "{b:02x} ");
            }
            for _ in chunk.len()..16 {
                dump.push_str("   ");
            }
            dump.push_str("  ");
            for &b in chunk {
                let ch = if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                };
                dump.push(ch);
            }
            dump.push('\n');
        }

        let res = decode_smpp_hex(&dump);
        assert!(res.input_error.is_none());
        assert_eq!(res.pdu_count, 2);
        assert_eq!(res.pdus[0].command_name, "enquire_link");
        assert_eq!(res.pdus[0].byte_offset, 0);
        assert_eq!(res.pdus[0].byte_length, 16);

        assert_eq!(res.pdus[1].command_name, "deliver_sm");
        assert_eq!(res.pdus[1].byte_offset, 16);
        let dlr = res.pdus[1].dlr.as_ref().expect("DLR should be parsed");
        assert_eq!(dlr.id, "1A2B");
        assert!(dlr.id_from_tlv);
        assert_eq!(dlr.id_as_dec.as_deref(), Some("6699"));
        assert_eq!(dlr.stat, "DELIVRD");
        assert!(dlr.is_terminal);
    }

    #[test]
    fn partial_header_decode_on_truncated_pdu() {
        // 20-byte buffer declaring a 60-byte submit_sm
        let truncated = "00 00 00 3C 00 00 00 04 00 00 00 00 00 00 00 09 00 05 00 41";
        let res = decode_smpp_hex(truncated);
        assert!(res.input_error.is_none());
        assert_eq!(res.pdu_count, 1);
        let pdu = &res.pdus[0];
        assert_eq!(pdu.command_name, "submit_sm");
        assert_eq!(pdu.sequence_number, Some(9));
        assert!(pdu.parse_error.is_some());
        // Header + service_type + source_addr_ton + source_addr_npi decoded before truncation!
        assert!(pdu.fields.len() >= 7);
    }

    #[test]
    fn standalone_dlr_parser_and_id_conversion() {
        let res = parse_dlr_text(
            "id:6699 sub:1 dlvrd:1 submit date:2612050715 done date:2612050716 stat:DELIVERED err:0 text:Hi",
        );
        assert!(res.valid);
        let dlr = res.dlr.unwrap();
        assert_eq!(dlr.id, "6699");
        assert_eq!(dlr.id_as_hex.as_deref(), Some("1A2B"));
        assert_eq!(dlr.stat, "DELIVRD");
        assert_eq!(dlr.sub, "001");
        assert!(dlr.is_terminal);

        // Bare hex ID conversion fallback
        let bare = parse_dlr_text("0x1A2B");
        assert!(!bare.valid);
        assert_eq!(
            bare.id_conversion.unwrap().as_decimal.as_deref(),
            Some("6699")
        );
    }

    #[test]
    fn decodes_bind_data_sm_v5_tlvs_utf16_and_hex_errors() {
        use smsg_smpp::{BindRequest, CommandId, DataSm, PduBody, PduHeader, SubmitSmResp};

        let bind = Pdu::bind_request(
            CommandId::BindTransceiver,
            1,
            BindRequest {
                system_id: "esme_01".into(),
                password: "secret".into(),
                system_type: "SMPP".into(),
                interface_version: 0x50,
                addr_ton: 0,
                addr_npi: 0,
                address_range: "".into(),
            },
        );
        let throttled = Pdu::new(
            PduHeader::new(CommandId::SubmitSmResp, CommandStatus::EsmeRthrottled, 2),
            PduBody::SubmitSmResp(SubmitSmResp {
                message_id: "".into(),
                tlvs: vec![Tlv::u8(tlv_tag::CONGESTION_STATE, 92)],
            }),
        );
        let data_sm = Pdu::data_sm(
            3,
            DataSm {
                source_addr_ton: 5,
                source_addr_npi: 0,
                source_addr: "ALERT".into(),
                dest_addr_ton: 1,
                dest_addr_npi: 1,
                destination_addr: "628123456789".into(),
                esm_class: 0x00,
                registered_delivery: 1,
                data_coding: 0x08,
                tlvs: vec![
                    Tlv::octet_string(
                        tlv_tag::MESSAGE_PAYLOAD,
                        smsg_sms::encode_text("Hi 👋", 8).unwrap(),
                    ),
                    Tlv::new(tlv_tag::ITS_SESSION_INFO, Bytes::from_static(&[0x05, 0x03])),
                ],
                ..Default::default()
            },
        );

        let mut wire = BytesMut::new();
        encode_frame(&bind, &mut wire).unwrap();
        encode_frame(&throttled, &mut wire).unwrap();
        encode_frame(&data_sm, &mut wire).unwrap();

        // Prefix with 0x tokens & colons
        let prefixed: String = wire
            .iter()
            .map(|b| format!("0x{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");

        let json_str = decode_smpp_hex_json(&prefixed);
        let parsed: DecodeSmppHexResult = serde_json::from_str(&json_str).unwrap();
        assert!(parsed.input_error.is_none());
        assert_eq!(parsed.pdu_count, 3);
        assert_eq!(parsed.pdus[0].command_name, "bind_transceiver");
        assert_eq!(parsed.pdus[1].status_name, "ESME_RTHROTTLED");
        assert_eq!(parsed.pdus[2].command_name, "data_sm");
        assert_eq!(
            parsed.pdus[2].short_message_decoded.as_ref().unwrap().text,
            "Hi 👋"
        );
        assert_eq!(
            parsed.pdus[2]
                .short_message_decoded
                .as_ref()
                .unwrap()
                .source,
            "message_payload_tlv"
        );
        assert!(
            parsed.pdus[2].tlvs[1]
                .decoded
                .contains("end_of_session=true")
        );

        // Odd hex error
        let odd = decode_smpp_hex("00 00 0");
        assert!(odd.input_error.is_some());

        // Invalid character error
        let bad = decode_smpp_hex("00 ZZ");
        assert!(bad.input_error.is_some());
    }

    #[test]
    fn grouped_hex_without_offsets_is_not_stripped_and_oversized_input_is_rejected() {
        // 4-byte grouped enquire_link PDU without offset column: must NOT strip `00000010`.
        let grouped = "00000010  00000015  00000000  00000001";
        let res = decode_smpp_hex(grouped);
        assert!(res.input_error.is_none(), "{:?}", res.input_error);
        assert_eq!(res.pdu_count, 1);
        assert_eq!(res.total_bytes, 16);
        assert_eq!(res.pdus[0].command_name, "enquire_link");

        // Input exceeding MAX_HEX_INPUT_BYTES returns a clean error without OOM.
        let huge = "00".repeat(MAX_HEX_INPUT_BYTES);
        let err_res = decode_smpp_hex(&huge);
        assert!(err_res.input_error.is_some());
        assert_eq!(err_res.pdu_count, 0);
    }

    #[test]
    fn parse_dlr_text_rejects_oversized_input_and_huge_numeric_id_fast() {
        let oversized = format!("id:{} stat:DELIVRD", "9".repeat(MAX_DLR_INPUT_BYTES + 1));
        let res = parse_dlr_text(&oversized);
        assert!(!res.valid);
        assert!(res.dlr.is_none());
        assert!(
            res.error
                .as_deref()
                .is_some_and(|e| e.contains("maximum size")),
            "expected max-size error, got {:?}",
            res.error
        );

        // Within input byte cap, a 4096-digit ID skips quadratic base conversion cleanly.
        let huge_id_dlr = format!("id:{} stat:DELIVRD", "9".repeat(4096));
        let t0 = std::time::Instant::now();
        let ok = parse_dlr_text(&huge_id_dlr);
        assert!(ok.valid);
        assert!(t0.elapsed().as_millis() < 100);
        let dlr = ok.dlr.expect("parsed dlr");
        assert!(dlr.id_as_hex.is_none());
    }
}
