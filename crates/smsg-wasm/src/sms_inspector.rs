//! Tool 1: SMS Segment, Cost & Trap Inspector backed by real `smsg-sms` and `smsg-core` logic.

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use smsg_core::connector::{
    AddressValidationError, MAX_ALPHANUMERIC_SENDER_SEPTETS, MAX_SMPP_ADDR_OCTETS,
    detect_and_normalize_ton_npi, detect_ton_npi, gsm7_septet_len, validate_smpp_address,
};
use smsg_sms::{
    ESM_CLASS_UDHI, NationalLanguage, NationalLanguageShift, SplitMethod, decode_text_with_shift,
    decode_text_with_udh, encode_gsm0338_with_shift, encode_text, select_national_language_shift,
    split_sms, udh_body_offset,
};
use std::fmt::Write as _;

/// Input options for [`analyze_sms_json`].
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct AnalyzeSmsOptions {
    /// `"auto"` (default) | `"gsm7"` | `"ucs2"`
    pub force_encoding: String,
    /// `"udh8"` (default) | `"udh16"` | `"sar"` | `"payload"`
    pub split_method: String,
    /// `"none"` (default) | `"auto"` | `"turkish"` | `"spanish"` | `"portuguese"`
    pub nli_table: String,
    /// Optional per-segment price for cost estimation (e.g. `0.0075`).
    pub cost_per_segment: Option<f64>,
    /// Optional monthly message volume for monthly cost / savings estimation.
    pub monthly_volume: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnalyzeSmsResult {
    pub encoding: String,
    pub data_coding: u8,
    pub data_coding_hex: String,
    pub char_count: usize,
    pub unit_count: usize,
    pub unit_label: String,
    pub single_limit: usize,
    pub multipart_limit: usize,
    pub segment_count: usize,
    pub pdu_count: usize,
    pub remaining_in_segment: usize,
    pub split_method: String,
    pub nli_locking: String,
    pub nli_single: String,
    pub segments: Vec<SegmentInfo>,
    pub cost_bombs: Vec<CostBombInfo>,
    pub extended_gsm7_chars: Vec<ExtendedGsm7Info>,
    pub sanitized: SanitizedPreview,
    pub nli_comparison: Option<NliComparison>,
    pub cost_estimate: Option<CostEstimate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SegmentInfo {
    pub index: usize,
    pub text: String,
    pub units: usize,
    pub udh_hex: String,
    pub payload_hex: String,
    pub wire_hex: String,
    pub total_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sar_tlvs_hex: Option<SarTlvsHex>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SarTlvsHex {
    pub sar_msg_ref_num: String,
    pub sar_total_segments: String,
    pub sar_segment_seqnum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CostBombInfo {
    pub char_index: usize,
    pub byte_offset: usize,
    pub character: String,
    pub codepoint: String,
    pub unicode_name_hint: String,
    pub gsm7_suggestion: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtendedGsm7Info {
    pub char_index: usize,
    pub byte_offset: usize,
    pub character: String,
    pub codepoint: String,
    pub septets: u8,
    pub escape_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SanitizedPreview {
    pub text: String,
    pub encoding: String,
    pub segment_count: usize,
    pub saved_segments: usize,
    pub replacements_count: usize,
    pub fully_gsm7: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NliComparison {
    pub recommended_table: String,
    pub locking: String,
    pub single: String,
    pub nli_segment_count: usize,
    pub ucs2_segment_count: usize,
    pub saved_segments: usize,
    pub udh_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CostEstimate {
    pub cost_per_segment: f64,
    pub monthly_volume: u64,
    pub per_message_cost: f64,
    pub monthly_cost: f64,
    pub sanitized_monthly_cost: f64,
    pub monthly_savings: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddressInspection {
    pub address: String,
    pub wire_address: String,
    pub ton: u8,
    pub ton_name: String,
    pub npi: u8,
    pub npi_name: String,
    pub address_type: String,
    pub valid: bool,
    pub valid_as_source: bool,
    pub valid_as_dest: bool,
    pub octet_length: usize,
    pub septet_length: Option<usize>,
    pub warnings: Vec<String>,
}

/// Analyze SMS text with real `smsg-sms` encoding, NLI shift, and multipart splitting.
pub fn analyze_sms_json(text: &str, options_json: &str) -> String {
    let options: AnalyzeSmsOptions = if options_json.trim().is_empty() {
        AnalyzeSmsOptions::default()
    } else {
        serde_json::from_str(options_json).unwrap_or_default()
    };
    let result = analyze_sms(text, &options);
    serde_json::to_string(&result).unwrap_or_else(|e| format!(r#"{{"error":"{e}"}}"#))
}

/// Maximum number of Unicode scalar values analyzed by [`analyze_sms`] to prevent browser tab OOM.
pub const MAX_SMS_INPUT_CHARS: usize = 65_536;

/// Core pure-Rust SMS analyzer.
pub fn analyze_sms(text: &str, options: &AnalyzeSmsOptions) -> AnalyzeSmsResult {
    let mut warnings: Vec<String> = Vec::new();
    let bounded_text: &str = match text.char_indices().nth(MAX_SMS_INPUT_CHARS) {
        Some((byte_idx, _)) => {
            warnings.push(format!(
                "Input truncated to {MAX_SMS_INPUT_CHARS} characters for browser analysis safety."
            ));
            &text[..byte_idx]
        }
        None => text,
    };
    let text = bounded_text;
    let force_mode = normalize_force_encoding(&options.force_encoding);
    let split_mode = normalize_split_method(&options.split_method);
    let nli_mode = normalize_nli_mode(&options.nli_table);

    let active_shift = resolve_nli_shift(text, nli_mode);
    let strict_gsm7 = encode_gsm0338_with_shift(text, active_shift, false);

    let use_ucs2 = match force_mode {
        ForceEncoding::Ucs2 => true,
        ForceEncoding::Gsm7 => false,
        ForceEncoding::Auto => strict_gsm7.is_err(),
    };

    // If falling back to UCS-2, NLI shift does not apply.
    let effective_shift = if use_ucs2 {
        NationalLanguageShift::DEFAULT
    } else {
        active_shift
    };

    let data_coding: u8 = if use_ucs2 { 8 } else { 0 };
    let encoding = if use_ucs2 {
        "UCS-2".to_owned()
    } else {
        format_gsm7_encoding_name(effective_shift)
    };

    let char_count = text.chars().count();

    // Scan cost bombs & extended GSM-7 chars against the effective GSM-7 alphabet (or active_shift).
    let scan_shift = if use_ucs2 {
        active_shift
    } else {
        effective_shift
    };
    let (cost_bombs, extended_gsm7_chars) = scan_characters(text, scan_shift);

    // Encode body bytes using real `smsg-sms` codecs.
    let encoded_body: Vec<u8> = if use_ucs2 {
        encode_text(text, 8).unwrap_or_default().to_vec()
    } else {
        match strict_gsm7 {
            Ok(bytes) => bytes,
            Err(_) => encode_gsm0338_with_shift(text, effective_shift, true).unwrap_or_default(),
        }
    };

    let unit_count = if use_ucs2 {
        encoded_body.len() / 2
    } else {
        encoded_body.len()
    };

    let (single_limit, multipart_limit) = compute_limits(use_ucs2, effective_shift, split_mode);

    let (segments, segment_count, pdu_count) = if text.is_empty() {
        (Vec::new(), 0, 0)
    } else {
        build_segments(
            &encoded_body,
            data_coding,
            use_ucs2,
            effective_shift,
            split_mode,
            single_limit,
            multipart_limit,
            &mut warnings,
        )
    };

    let remaining_in_segment = if segment_count == 0 {
        single_limit
    } else if segment_count == 1 {
        single_limit.saturating_sub(unit_count)
    } else if matches!(split_mode, SplitMode::Payload) {
        let rem = unit_count % multipart_limit;
        if rem == 0 { 0 } else { multipart_limit - rem }
    } else {
        let last_units = segments.last().map_or(0, |s| s.units);
        multipart_limit.saturating_sub(last_units)
    };

    // Build 1-click GSM-7 sanitization preview.
    let sanitized = build_sanitized_preview(text, segment_count, split_mode);

    // Build NLI comparison whenever default GSM-7 would fail and an NLI table saves segments.
    let nli_comparison = build_nli_comparison(text, split_mode);

    // Cost estimation when `cost_per_segment` is supplied.
    let cost_estimate = options
        .cost_per_segment
        .filter(|c| c.is_finite() && *c >= 0.0)
        .and_then(|cps| {
            let vol = options.monthly_volume.unwrap_or(0);
            let per_message_cost = (segment_count as f64) * cps;
            let monthly_cost = per_message_cost * (vol as f64);
            let sanitized_monthly_cost = (sanitized.segment_count as f64) * cps * (vol as f64);
            let monthly_savings = (monthly_cost - sanitized_monthly_cost).max(0.0);
            if !(per_message_cost.is_finite()
                && monthly_cost.is_finite()
                && sanitized_monthly_cost.is_finite()
                && monthly_savings.is_finite())
            {
                warnings.push("Cost estimate overflowed finite floating-point range.".to_owned());
                return None;
            }
            Some(CostEstimate {
                cost_per_segment: cps,
                monthly_volume: vol,
                per_message_cost,
                monthly_cost,
                sanitized_monthly_cost,
                monthly_savings,
            })
        });

    AnalyzeSmsResult {
        encoding,
        data_coding,
        data_coding_hex: format!("0x{data_coding:02X}"),
        char_count,
        unit_count,
        unit_label: if use_ucs2 {
            "UTF-16 code units".to_owned()
        } else {
            "septets".to_owned()
        },
        single_limit,
        multipart_limit,
        segment_count,
        pdu_count,
        remaining_in_segment,
        split_method: split_mode.as_str().to_owned(),
        nli_locking: nli_name(effective_shift.locking).to_owned(),
        nli_single: nli_name(effective_shift.single).to_owned(),
        segments,
        cost_bombs,
        extended_gsm7_chars,
        sanitized,
        nli_comparison,
        cost_estimate,
        warnings,
    }
}

/// Inspect an SMPP address using real `smsg-core` TON/NPI detection and validation.
pub fn inspect_address_json(address: &str) -> String {
    let result = inspect_address(address);
    serde_json::to_string(&result).unwrap_or_else(|e| format!(r#"{{"error":"{e}"}}"#))
}

/// Core pure-Rust SMPP address inspector.
pub fn inspect_address(address: &str) -> AddressInspection {
    let (detected_ton, detected_npi) = detect_ton_npi(address);
    let (wire_addr, ton, npi) = detect_and_normalize_ton_npi(address);
    debug_assert_eq!((detected_ton, detected_npi), (ton, npi));

    let address_type = if address.is_empty() {
        "empty"
    } else if ton == 5 {
        "alphanumeric"
    } else if ton == 1 {
        "international_e164"
    } else if wire_addr.len() <= 6 && !wire_addr.starts_with('0') {
        "short_code"
    } else {
        "national"
    };

    let src_res = validate_smpp_address(wire_addr, ton, true);
    let dst_res = validate_smpp_address(wire_addr, ton, false);
    let septet_length = if ton == 5 {
        gsm7_septet_len(wire_addr).ok()
    } else {
        None
    };

    let mut warnings = Vec::new();
    if wire_addr != address {
        warnings.push(format!(
            "Leading '+' is stripped on the SMPP wire for TON=1 International ('{wire_addr}') to avoid carrier ESME_RINVDSTADR/ESME_RINVSRCADR rejections."
        ));
    }
    if address.is_empty() {
        warnings.push(
            "Empty address is valid for source_addr (maps to TON=0/NPI=0), but invalid for destination_addr."
                .to_owned(),
        );
    }
    if let Err(err) = &src_res {
        warnings.push(format_address_error(err));
    } else if let Err(err) = &dst_res
        && !address.is_empty()
    {
        warnings.push(format_address_error(err));
    }
    if ton == 5 {
        warnings.push(
            "Alphanumeric addresses (TON=5) are valid as source_addr (Sender ID) only; SMS recipients cannot be addressed with TON=5."
                .to_owned(),
        );
        if let Some(s) = septet_length
            && s <= MAX_ALPHANUMERIC_SENDER_SEPTETS
            && s > wire_addr.chars().count()
        {
            warnings.push(format!(
                "Contains GSM-7 extension character(s) costing 2 septets each ({s}/{MAX_ALPHANUMERIC_SENDER_SEPTETS} septets used)."
            ));
        }
    }
    if ton == 1 && wire_addr.len() > 15 && wire_addr.len() <= MAX_SMPP_ADDR_OCTETS {
        warnings.push(format!(
            "ITU-T E.164 international numbers are at most 15 digits (got {} digits; SMPP wire cap is {MAX_SMPP_ADDR_OCTETS} octets).",
            wire_addr.len()
        ));
    }

    AddressInspection {
        address: address.to_owned(),
        wire_address: wire_addr.to_owned(),
        ton,
        ton_name: ton_name(ton).to_owned(),
        npi,
        npi_name: npi_name(npi).to_owned(),
        address_type: address_type.to_owned(),
        valid: src_res.is_ok(),
        valid_as_source: src_res.is_ok(),
        valid_as_dest: dst_res.is_ok() && ton != 5,
        octet_length: wire_addr.len(),
        septet_length,
        warnings,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForceEncoding {
    Auto,
    Gsm7,
    Ucs2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SplitMode {
    Udh8,
    Udh16,
    Sar,
    Payload,
}

impl SplitMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Udh8 => "udh8",
            Self::Udh16 => "udh16",
            Self::Sar => "sar",
            Self::Payload => "payload",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NliMode {
    None,
    Auto,
    Turkish,
    Spanish,
    Portuguese,
}

fn normalize_force_encoding(s: &str) -> ForceEncoding {
    match s.trim().to_ascii_lowercase().as_str() {
        "gsm7" | "gsm-7" | "gsm0338" => ForceEncoding::Gsm7,
        "ucs2" | "ucs-2" | "utf16" | "utf-16" | "unicode" => ForceEncoding::Ucs2,
        _ => ForceEncoding::Auto,
    }
}

fn normalize_split_method(s: &str) -> SplitMode {
    match s.trim().to_ascii_lowercase().as_str() {
        "udh16" | "udh-16" => SplitMode::Udh16,
        "sar" | "tlv" => SplitMode::Sar,
        "payload" | "message_payload" | "0x0424" => SplitMode::Payload,
        _ => SplitMode::Udh8,
    }
}

fn normalize_nli_mode(s: &str) -> NliMode {
    match s.trim().to_ascii_lowercase().as_str() {
        "auto" => NliMode::Auto,
        "turkish" | "tr" => NliMode::Turkish,
        "spanish" | "es" => NliMode::Spanish,
        "portuguese" | "pt" => NliMode::Portuguese,
        _ => NliMode::None,
    }
}

fn resolve_nli_shift(text: &str, mode: NliMode) -> NationalLanguageShift {
    match mode {
        NliMode::None => NationalLanguageShift::DEFAULT,
        NliMode::Auto => {
            select_national_language_shift(text).unwrap_or(NationalLanguageShift::DEFAULT)
        }
        NliMode::Turkish => NationalLanguageShift {
            locking: NationalLanguage::Turkish,
            single: NationalLanguage::Turkish,
        },
        NliMode::Spanish => NationalLanguageShift {
            locking: NationalLanguage::Default,
            single: NationalLanguage::Spanish,
        },
        NliMode::Portuguese => NationalLanguageShift {
            locking: NationalLanguage::Portuguese,
            single: NationalLanguage::Portuguese,
        },
    }
}

fn format_gsm7_encoding_name(shift: NationalLanguageShift) -> String {
    if shift.is_default() {
        "GSM-7".to_owned()
    } else if shift.locking == shift.single {
        format!("GSM-7 (NLI: {})", nli_name(shift.locking))
    } else if matches!(shift.locking, NationalLanguage::Default) {
        format!("GSM-7 (NLI: {} Single Shift)", nli_name(shift.single))
    } else {
        format!(
            "GSM-7 (NLI: {} Locking / {} Single)",
            nli_name(shift.locking),
            nli_name(shift.single)
        )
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

fn compute_limits(
    use_ucs2: bool,
    shift: NationalLanguageShift,
    split_mode: SplitMode,
) -> (usize, usize) {
    if use_ucs2 {
        return match split_mode {
            SplitMode::Udh16 => (70, 66),
            _ => (70, 67),
        };
    }

    let nli_ieis_len = shift.to_udh_ieis().len();
    let single_udh_total = if nli_ieis_len > 0 {
        1 + nli_ieis_len
    } else {
        0
    };
    let single_limit = if single_udh_total > 0 {
        ((140usize.saturating_sub(single_udh_total)) * 8) / 7
    } else {
        160
    };

    let multipart_udh_total = match split_mode {
        SplitMode::Udh8 | SplitMode::Payload => 1 + 5 + nli_ieis_len,
        SplitMode::Udh16 => 1 + 6 + nli_ieis_len,
        SplitMode::Sar => {
            if nli_ieis_len > 0 {
                1 + nli_ieis_len
            } else {
                6 // SAR carrier segmentation aligns with 153-septet standard multipart limit
            }
        }
    };
    let multipart_limit = if multipart_udh_total == 6 && nli_ieis_len == 0 {
        153
    } else {
        ((140usize.saturating_sub(multipart_udh_total)) * 8) / 7
    };

    (single_limit, multipart_limit)
}

#[allow(clippy::too_many_arguments)]
fn build_segments(
    encoded_body: &[u8],
    data_coding: u8,
    use_ucs2: bool,
    shift: NationalLanguageShift,
    split_mode: SplitMode,
    single_limit: usize,
    multipart_limit: usize,
    warnings: &mut Vec<String>,
) -> (Vec<SegmentInfo>, usize, usize) {
    let nli_udh = if use_ucs2 { None } else { shift.to_udh() };
    let unit_count = if use_ucs2 {
        encoded_body.len() / 2
    } else {
        encoded_body.len()
    };

    // SMPP `message_payload` TLV 0x0424 carries the entire payload in 1 PDU.
    if matches!(split_mode, SplitMode::Payload) {
        let mut full_bytes = Vec::new();
        if let Some(udh) = &nli_udh {
            full_bytes.extend_from_slice(udh);
        }
        full_bytes.extend_from_slice(encoded_body);

        if full_bytes.len() > u16::MAX as usize {
            warnings.push(format!(
                "SMPP message_payload TLV (0x0424) supports at most 65,535 bytes; wire_hex truncated from {} bytes.",
                full_bytes.len()
            ));
        }
        let len_u16 = full_bytes.len().min(u16::MAX as usize) as u16;
        let emitted_bytes = &full_bytes[..len_u16 as usize];
        let [len_hi, len_lo] = len_u16.to_be_bytes();
        let tlv_header = [0x04u8, 0x24, len_hi, len_lo];
        let mut wire = Vec::with_capacity(4 + emitted_bytes.len());
        wire.extend_from_slice(&tlv_header);
        wire.extend_from_slice(emitted_bytes);

        let seg_text = if use_ucs2 {
            decode_text_with_shift(encoded_body, 8, NationalLanguageShift::DEFAULT)
        } else {
            decode_text_with_shift(encoded_body, 0, shift)
        };

        let billed_segments = if unit_count <= single_limit {
            1
        } else {
            unit_count.div_ceil(multipart_limit)
        };

        let seg = SegmentInfo {
            index: 1,
            text: seg_text,
            units: unit_count,
            udh_hex: bytes_to_hex_spaced(&tlv_header),
            payload_hex: bytes_to_hex_spaced(emitted_bytes),
            wire_hex: bytes_to_hex_spaced(&wire),
            total_bytes: wire.len(),
            sar_tlvs_hex: None,
        };
        return (vec![seg], billed_segments, 1);
    }

    let method = match split_mode {
        SplitMode::Udh8 => SplitMethod::Udh8,
        SplitMode::Udh16 => SplitMethod::Udh16,
        SplitMode::Sar => SplitMethod::Sar,
        SplitMode::Payload => unreachable!(),
    };

    // Construct full payload (prepending NLI UDH if active) and invoke real `smsg_sms::split_sms`.
    let (base_esm_class, full_payload) = if let Some(udh) = &nli_udh {
        let mut combined = Vec::with_capacity(udh.len() + encoded_body.len());
        combined.extend_from_slice(udh);
        combined.extend_from_slice(encoded_body);
        (ESM_CLASS_UDHI, Bytes::from(combined))
    } else {
        (0x00u8, Bytes::copy_from_slice(encoded_body))
    };

    // Edge case: when NLI UDH is present (e.g. 7 bytes) and unpacked septets are in
    // (single_limit..=160 - udh.len()], raw unpacked len <= 160 even though packed 7-bit + UDH
    // exceeds 140 octets on the air interface. Force multipart split respecting NLI UDH limits.
    let needs_nli_boundary_split =
        nli_udh.is_some() && !use_ucs2 && unit_count > single_limit && full_payload.len() <= 160;

    let expected_unbounded_segments = if unit_count <= single_limit {
        1
    } else {
        unit_count.div_ceil(multipart_limit)
    };
    if expected_unbounded_segments > 255 {
        warnings.push(format!(
            "Message requires {expected_unbounded_segments} segments, exceeding the SMPP UDH/SAR maximum of 255 parts; output truncated to 255 segments."
        ));
    }

    let raw_segments = if needs_nli_boundary_split {
        split_nli_boundary_gsm7(encoded_body, shift, method, multipart_limit)
    } else {
        split_sms(
            full_payload,
            data_coding,
            method,
            0x01,
            base_esm_class,
            1,
            255,
        )
    };

    let mut out = Vec::with_capacity(raw_segments.len());
    for (i, seg) in raw_segments.iter().enumerate() {
        let body_off = udh_body_offset(seg.esm_class, &seg.payload);
        let udh_bytes = &seg.payload[..body_off];
        let body_bytes = &seg.payload[body_off..];

        let units = if use_ucs2 {
            body_bytes.len() / 2
        } else {
            body_bytes.len()
        };

        let text_decoded = if body_off > 0 {
            decode_text_with_udh(&seg.payload, data_coding, seg.esm_class)
        } else {
            decode_text_with_shift(body_bytes, data_coding, shift)
        };

        let sar_tlvs_hex = match (seg.sar_ref, seg.sar_total, seg.sar_seq) {
            (Some(r), Some(t), Some(s)) => {
                let [rh, rl] = r.to_be_bytes();
                Some(SarTlvsHex {
                    sar_msg_ref_num: format!("02 0C 00 02 {rh:02X} {rl:02X}"),
                    sar_total_segments: format!("02 0E 00 01 {t:02X}"),
                    sar_segment_seqnum: format!("02 0F 00 01 {s:02X}"),
                })
            }
            _ => None,
        };

        let udh_hex = if !udh_bytes.is_empty() {
            bytes_to_hex_spaced(udh_bytes)
        } else if let Some(sar) = &sar_tlvs_hex {
            format!(
                "{} {} {}",
                sar.sar_msg_ref_num, sar.sar_total_segments, sar.sar_segment_seqnum
            )
        } else {
            String::new()
        };

        out.push(SegmentInfo {
            index: i + 1,
            text: text_decoded,
            units,
            udh_hex,
            payload_hex: bytes_to_hex_spaced(body_bytes),
            wire_hex: bytes_to_hex_spaced(&seg.payload),
            total_bytes: seg.payload.len(),
            sar_tlvs_hex,
        });
    }

    let count = out.len();
    (out, count, count)
}

/// Handles the narrow NLI GSM-7 boundary where unpacked `udh.len() + septets.len() <= 160`
/// but `septets.len() > single_limit` (e.g. 153..=153 septets with a 7-byte NLI UDH).
fn split_nli_boundary_gsm7(
    encoded_body: &[u8],
    shift: NationalLanguageShift,
    method: SplitMethod,
    slice_len: usize,
) -> Vec<smsg_sms::SmsSegment> {
    let mut chunks: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    let mut cur = 0usize;
    while cur < encoded_body.len() {
        let step = if encoded_body[cur] == smsg_sms::GSM7_ESC && cur + 1 < encoded_body.len() {
            2
        } else {
            1
        };
        if (cur - start) + step > slice_len && cur > start {
            chunks.push(&encoded_body[start..cur]);
            start = cur;
        }
        cur += step;
    }
    if start < encoded_body.len() {
        chunks.push(&encoded_body[start..]);
    }

    let nli_ieis = shift.to_udh_ieis();
    let total = chunks.len() as u8;
    let mut segs = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let seq = (idx + 1) as u8;
        let is_last = seq == total;
        let mut buf = Vec::new();
        match method {
            SplitMethod::Udh8 => {
                buf.push((5 + nli_ieis.len()) as u8);
                buf.extend_from_slice(&[0x00, 0x03, 0x01, total, seq]);
                buf.extend_from_slice(&nli_ieis);
                buf.extend_from_slice(chunk);
                segs.push(smsg_sms::SmsSegment {
                    payload: Bytes::from(buf),
                    esm_class: ESM_CLASS_UDHI,
                    registered_delivery: u8::from(is_last),
                    sar_ref: None,
                    sar_total: None,
                    sar_seq: None,
                    more_messages_to_send: Some(u8::from(!is_last)),
                });
            }
            SplitMethod::Udh16 => {
                buf.push((6 + nli_ieis.len()) as u8);
                buf.extend_from_slice(&[0x08, 0x04, 0x00, 0x01, total, seq]);
                buf.extend_from_slice(&nli_ieis);
                buf.extend_from_slice(chunk);
                segs.push(smsg_sms::SmsSegment {
                    payload: Bytes::from(buf),
                    esm_class: ESM_CLASS_UDHI,
                    registered_delivery: u8::from(is_last),
                    sar_ref: None,
                    sar_total: None,
                    sar_seq: None,
                    more_messages_to_send: Some(u8::from(!is_last)),
                });
            }
            SplitMethod::Sar => {
                buf.push(nli_ieis.len() as u8);
                buf.extend_from_slice(&nli_ieis);
                buf.extend_from_slice(chunk);
                segs.push(smsg_sms::SmsSegment {
                    payload: Bytes::from(buf),
                    esm_class: ESM_CLASS_UDHI,
                    registered_delivery: u8::from(is_last),
                    sar_ref: Some(1),
                    sar_total: Some(total),
                    sar_seq: Some(seq),
                    more_messages_to_send: Some(u8::from(!is_last)),
                });
            }
        }
    }
    segs
}

fn scan_characters(
    text: &str,
    shift: NationalLanguageShift,
) -> (Vec<CostBombInfo>, Vec<ExtendedGsm7Info>) {
    let mut bombs = Vec::new();
    let mut extended = Vec::new();
    let mut buf = [0u8; 4];

    for (char_index, (byte_offset, ch)) in text.char_indices().enumerate() {
        let s = ch.encode_utf8(&mut buf);
        match encode_gsm0338_with_shift(s, shift, false) {
            Ok(bytes) => {
                if bytes.len() == 2 {
                    extended.push(ExtendedGsm7Info {
                        char_index,
                        byte_offset,
                        character: s.to_owned(),
                        codepoint: format!("U+{:04X}", ch as u32),
                        septets: 2,
                        escape_hex: format!("{:02X} {:02X}", bytes[0], bytes[1]),
                    });
                }
            }
            Err(_) => {
                let (hint, suggestion) = classify_non_gsm7_char(ch);
                bombs.push(CostBombInfo {
                    char_index,
                    byte_offset,
                    character: s.to_owned(),
                    codepoint: format!("U+{:04X}", ch as u32),
                    unicode_name_hint: hint.to_owned(),
                    gsm7_suggestion: suggestion.map(str::to_owned),
                });
            }
        }
    }

    (bombs, extended)
}

fn build_sanitized_preview(
    text: &str,
    original_segments: usize,
    split_mode: SplitMode,
) -> SanitizedPreview {
    let mut sanitized_text = String::with_capacity(text.len());
    let mut replacements_count = 0usize;
    let mut buf = [0u8; 4];

    for ch in text.chars() {
        let s = ch.encode_utf8(&mut buf);
        if encode_gsm0338_with_shift(s, NationalLanguageShift::DEFAULT, false).is_ok() {
            sanitized_text.push(ch);
        } else if let (_, Some(repl)) = classify_non_gsm7_char(ch) {
            sanitized_text.push_str(repl);
            replacements_count += 1;
        } else {
            sanitized_text.push(ch);
        }
    }

    let strict_ok =
        encode_gsm0338_with_shift(&sanitized_text, NationalLanguageShift::DEFAULT, false);
    let fully_gsm7 = strict_ok.is_ok();
    let san_encoding = if fully_gsm7 { "GSM-7" } else { "UCS-2" };

    let san_segments = if sanitized_text.is_empty() {
        0
    } else {
        let (single_lim, multi_lim) =
            compute_limits(!fully_gsm7, NationalLanguageShift::DEFAULT, split_mode);
        let body = if fully_gsm7 {
            strict_ok.unwrap_or_default()
        } else {
            encode_text(&sanitized_text, 8).unwrap_or_default().to_vec()
        };
        let mut ignored_warnings = Vec::new();
        let (_, seg_count, _) = build_segments(
            &body,
            if fully_gsm7 { 0 } else { 8 },
            !fully_gsm7,
            NationalLanguageShift::DEFAULT,
            split_mode,
            single_lim,
            multi_lim,
            &mut ignored_warnings,
        );
        seg_count
    };

    SanitizedPreview {
        text: sanitized_text,
        encoding: san_encoding.to_owned(),
        segment_count: san_segments,
        saved_segments: original_segments.saturating_sub(san_segments),
        replacements_count,
        fully_gsm7,
    }
}

fn build_nli_comparison(text: &str, split_mode: SplitMode) -> Option<NliComparison> {
    if text.is_empty() {
        return None;
    }
    // Only suggest NLI when default GSM-7 cannot encode the text strictly.
    if encode_gsm0338_with_shift(text, NationalLanguageShift::DEFAULT, false).is_ok() {
        return None;
    }

    // Check if `select_national_language_shift` or any locking+single candidate covers `text`.
    let candidates = [
        NationalLanguageShift {
            locking: NationalLanguage::Default,
            single: NationalLanguage::Turkish,
        },
        NationalLanguageShift {
            locking: NationalLanguage::Turkish,
            single: NationalLanguage::Turkish,
        },
        NationalLanguageShift {
            locking: NationalLanguage::Default,
            single: NationalLanguage::Spanish,
        },
        NationalLanguageShift {
            locking: NationalLanguage::Default,
            single: NationalLanguage::Portuguese,
        },
        NationalLanguageShift {
            locking: NationalLanguage::Portuguese,
            single: NationalLanguage::Portuguese,
        },
    ];

    let ucs2_body = encode_text(text, 8).ok()?;
    let (ucs2_single, ucs2_multi) =
        compute_limits(true, NationalLanguageShift::DEFAULT, split_mode);
    let mut ignored_warnings = Vec::new();
    let (_, ucs2_segments, _) = build_segments(
        &ucs2_body,
        8,
        true,
        NationalLanguageShift::DEFAULT,
        split_mode,
        ucs2_single,
        ucs2_multi,
        &mut ignored_warnings,
    );

    let mut best: Option<(NationalLanguageShift, usize, usize)> = None;
    for shift in candidates {
        if let Ok(encoded) = encode_gsm0338_with_shift(text, shift, false) {
            let (s_lim, m_lim) = compute_limits(false, shift, split_mode);
            let (_, nli_segs, _) = build_segments(
                &encoded,
                0,
                false,
                shift,
                split_mode,
                s_lim,
                m_lim,
                &mut ignored_warnings,
            );
            let score = (nli_segs, encoded.len());
            if best.is_none_or(|(_, b_segs, b_units)| score < (b_segs, b_units)) {
                best = Some((shift, nli_segs, encoded.len()));
            }
        }
    }

    let (best_shift, nli_segment_count, _) = best?;
    let recommended_table = if !matches!(best_shift.locking, NationalLanguage::Default) {
        nli_name(best_shift.locking).to_ascii_lowercase()
    } else {
        nli_name(best_shift.single).to_ascii_lowercase()
    };
    let udh_hex = best_shift
        .to_udh()
        .map(|u| bytes_to_hex_spaced(&u))
        .unwrap_or_default();

    Some(NliComparison {
        recommended_table,
        locking: nli_name(best_shift.locking).to_owned(),
        single: nli_name(best_shift.single).to_owned(),
        nli_segment_count,
        ucs2_segment_count: ucs2_segments,
        saved_segments: ucs2_segments.saturating_sub(nli_segment_count),
        udh_hex,
    })
}

/// Classifies a non-GSM-7 character with a human-readable hint and an optional clean GSM-7 replacement.
fn classify_non_gsm7_char(ch: char) -> (&'static str, Option<&'static str>) {
    match ch {
        '\u{2018}' => ("Left Single Quotation Mark (smart quote)", Some("'")),
        '\u{2019}' => ("Right Single Quotation Mark / Curly Apostrophe", Some("'")),
        '\u{201A}' => ("Single Low-9 Quotation Mark", Some("'")),
        '\u{201B}' => ("Single High-Reversed-9 Quotation Mark", Some("'")),
        '\u{2032}' => ("Prime", Some("'")),
        '\u{201C}' => ("Left Double Quotation Mark (smart quote)", Some("\"")),
        '\u{201D}' => ("Right Double Quotation Mark (smart quote)", Some("\"")),
        '\u{201E}' => ("Double Low-9 Quotation Mark", Some("\"")),
        '\u{2033}' => ("Double Prime", Some("\"")),
        '\u{00AB}' | '\u{00BB}' => ("Guillemet Quotation Mark", Some("\"")),
        '\u{2013}' => ("En Dash", Some("-")),
        '\u{2014}' => ("Em Dash", Some("-")),
        '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2015}' | '\u{2212}' => {
            ("Unicode Hyphen / Minus Sign", Some("-"))
        }
        '\u{2026}' => ("Horizontal Ellipsis", Some("...")),
        '\u{00A0}' => ("Non-Breaking Space (NBSP)", Some(" ")),
        '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => {
            ("Unicode Whitespace", Some(" "))
        }
        '\u{200B}' => ("Zero-Width Space (invisible trap)", Some("")),
        '\u{200C}' => ("Zero-Width Non-Joiner (invisible trap)", Some("")),
        '\u{200D}' => ("Zero-Width Joiner (invisible trap)", Some("")),
        '\u{FEFF}' => ("Byte Order Mark / ZWNBSP (invisible trap)", Some("")),
        '\u{00AD}' => ("Soft Hyphen (invisible trap)", Some("")),
        '`' => ("Grave Accent / Backtick (NOT in GSM-7!)", Some("'")),
        '\u{2022}' => ("Bullet", Some("-")),
        '\u{00B7}' => ("Middle Dot", Some(".")),
        '\u{2122}' => ("Trade Mark Sign", Some("TM")),
        '\u{00A9}' => ("Copyright Sign", Some("(c)")),
        '\u{00AE}' => ("Registered Sign", Some("(R)")),
        '\u{00B0}' => ("Degree Sign", Some(" deg")),
        '\u{00D7}' => ("Multiplication Sign", Some("x")),
        '\u{00F7}' => ("Division Sign", Some("/")),
        '\u{00BD}' => ("Vulgar Fraction One Half", Some("1/2")),
        '\u{00BC}' => ("Vulgar Fraction One Quarter", Some("1/4")),
        '\u{00BE}' => ("Vulgar Fraction Three Quarters", Some("3/4")),
        '\u{00A2}' => ("Cent Sign", Some("c")),
        // Common Latin diacritics outside default GSM-7 (many recoverable via NLI!)
        '\u{00E1}' => (
            "Latin Small Letter a with Acute (Spanish/Portuguese NLI)",
            Some("a"),
        ),
        '\u{00C1}' => (
            "Latin Capital Letter A with Acute (Spanish/Portuguese NLI)",
            Some("A"),
        ),
        '\u{00E2}' => (
            "Latin Small Letter a with Circumflex (Portuguese NLI)",
            Some("a"),
        ),
        '\u{00C2}' => (
            "Latin Capital Letter A with Circumflex (Portuguese NLI)",
            Some("A"),
        ),
        '\u{00E3}' => (
            "Latin Small Letter a with Tilde (Portuguese NLI)",
            Some("a"),
        ),
        '\u{00C3}' => (
            "Latin Capital Letter A with Tilde (Portuguese NLI)",
            Some("A"),
        ),
        '\u{00C0}' => (
            "Latin Capital Letter A with Grave (Portuguese NLI)",
            Some("A"),
        ),
        '\u{00EA}' => (
            "Latin Small Letter e with Circumflex (Portuguese NLI)",
            Some("e"),
        ),
        '\u{00CA}' => (
            "Latin Capital Letter E with Circumflex (Portuguese NLI)",
            Some("E"),
        ),
        '\u{00ED}' => (
            "Latin Small Letter i with Acute (Spanish/Portuguese NLI)",
            Some("i"),
        ),
        '\u{00CD}' => (
            "Latin Capital Letter I with Acute (Spanish/Portuguese NLI)",
            Some("I"),
        ),
        '\u{00F3}' => (
            "Latin Small Letter o with Acute (Spanish/Portuguese NLI)",
            Some("o"),
        ),
        '\u{00D3}' => (
            "Latin Capital Letter O with Acute (Spanish/Portuguese NLI)",
            Some("O"),
        ),
        '\u{00F4}' => (
            "Latin Small Letter o with Circumflex (Portuguese NLI)",
            Some("o"),
        ),
        '\u{00D4}' => (
            "Latin Capital Letter O with Circumflex (Portuguese NLI)",
            Some("O"),
        ),
        '\u{00F5}' => (
            "Latin Small Letter o with Tilde (Portuguese NLI)",
            Some("o"),
        ),
        '\u{00D5}' => (
            "Latin Capital Letter O with Tilde (Portuguese NLI)",
            Some("O"),
        ),
        '\u{00FA}' => (
            "Latin Small Letter u with Acute (Spanish/Portuguese NLI)",
            Some("u"),
        ),
        '\u{00DA}' => (
            "Latin Capital Letter U with Acute (Spanish/Portuguese NLI)",
            Some("U"),
        ),
        '\u{00E7}' => (
            "Latin Small Letter c with Cedilla (Turkish/Spanish/Portuguese NLI)",
            Some("c"),
        ),
        '\u{011E}' => ("Latin Capital Letter G with Breve (Turkish NLI)", Some("G")),
        '\u{011F}' => ("Latin Small Letter g with Breve (Turkish NLI)", Some("g")),
        '\u{0130}' => (
            "Latin Capital Letter I with Dot Above (Turkish NLI)",
            Some("I"),
        ),
        '\u{0131}' => ("Latin Small Letter Dotless i (Turkish NLI)", Some("i")),
        '\u{015E}' => (
            "Latin Capital Letter S with Cedilla (Turkish NLI)",
            Some("S"),
        ),
        '\u{015F}' => ("Latin Small Letter s with Cedilla (Turkish NLI)", Some("s")),
        '\t' => ("Horizontal Tab (NOT in GSM-7!)", Some(" ")),
        c if (c as u32) >= 0x1F300 => (
            "Emoji / Pictograph (4-byte UTF-16 surrogate pair = 2 UCS-2 units)",
            None,
        ),
        c if ('\u{2600}'..='\u{27BF}').contains(&c) => ("Unicode Symbol / Dingbat / Emoji", None),
        c if ('\u{0400}'..='\u{04FF}').contains(&c) => ("Cyrillic Character", None),
        c if ('\u{0600}'..='\u{06FF}').contains(&c) => ("Arabic Character", None),
        c if ('\u{4E00}'..='\u{9FFF}').contains(&c)
            || ('\u{3040}'..='\u{30FF}').contains(&c)
            || ('\u{AC00}'..='\u{D7AF}').contains(&c) =>
        {
            ("CJK / Hangul / Kana Character", None)
        }
        _ => ("Non-GSM-7 Unicode Character (forces UCS-2)", None),
    }
}

fn format_address_error(err: &AddressValidationError) -> String {
    err.to_string()
}

const fn ton_name(ton: u8) -> &'static str {
    match ton {
        0 => "Unknown",
        1 => "International",
        2 => "National",
        3 => "Network Specific",
        4 => "Subscriber Number",
        5 => "Alphanumeric",
        6 => "Abbreviated",
        _ => "Reserved",
    }
}

const fn npi_name(npi: u8) -> &'static str {
    match npi {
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

    #[test]
    fn analyzes_single_and_multipart_gsm7_with_extension_chars() {
        let short = analyze_sms("Hello €100 [promo]", &AnalyzeSmsOptions::default());
        assert_eq!(short.encoding, "GSM-7");
        assert_eq!(short.data_coding, 0);
        assert_eq!(short.char_count, 18);
        // '€', '[', ']' each cost 2 septets -> 18 + 3 = 21 septets
        assert_eq!(short.unit_count, 21);
        assert_eq!(short.segment_count, 1);
        assert_eq!(short.single_limit, 160);
        assert_eq!(short.multipart_limit, 153);
        assert_eq!(short.remaining_in_segment, 139);
        assert!(short.cost_bombs.is_empty());
        assert_eq!(short.extended_gsm7_chars.len(), 3);
        assert_eq!(short.extended_gsm7_chars[0].character, "€");
        assert_eq!(short.extended_gsm7_chars[0].escape_hex, "1B 65");

        // Multipart GSM-7 split via UDH8 never breaks '€' escape pair at boundary 152/153
        let boundary_text = format!("{}€{}", "A".repeat(152), "B".repeat(10));
        let multi = analyze_sms(&boundary_text, &AnalyzeSmsOptions::default());
        assert_eq!(multi.segment_count, 2);
        assert_eq!(multi.segments[0].units, 152);
        assert_eq!(multi.segments[0].udh_hex, "05 00 03 01 02 01");
        assert_eq!(multi.segments[1].units, 12);
        assert_eq!(multi.segments[1].udh_hex, "05 00 03 01 02 02");
        assert!(multi.segments[1].text.starts_with('€'));
    }

    #[test]
    fn detects_smart_quote_cost_bomb_sanitizes_and_estimates_savings() {
        // 150-char English text with ONE curly apostrophe -> 3 UCS-2 segments instead of 1 GSM-7!
        let text = format!(
            "Don\u{2019}t forget your appointment today! {}",
            "A".repeat(112)
        );
        let opts = AnalyzeSmsOptions {
            cost_per_segment: Some(0.01),
            monthly_volume: Some(100_000),
            ..Default::default()
        };
        let res = analyze_sms(&text, &opts);
        assert_eq!(res.encoding, "UCS-2");
        assert_eq!(res.data_coding, 8);
        assert_eq!(res.segment_count, 3);
        assert_eq!(res.cost_bombs.len(), 1);
        assert_eq!(res.cost_bombs[0].codepoint, "U+2019");
        assert_eq!(res.cost_bombs[0].gsm7_suggestion.as_deref(), Some("'"));

        assert!(res.sanitized.fully_gsm7);
        assert_eq!(res.sanitized.encoding, "GSM-7");
        assert_eq!(res.sanitized.segment_count, 1);
        assert_eq!(res.sanitized.saved_segments, 2);
        assert_eq!(res.sanitized.replacements_count, 1);

        let est = res.cost_estimate.unwrap();
        assert!((est.monthly_cost - 3000.0).abs() < 0.01);
        assert!((est.sanitized_monthly_cost - 1000.0).abs() < 0.01);
        assert!((est.monthly_savings - 2000.0).abs() < 0.01);
    }

    #[test]
    fn nli_comparison_and_turkish_auto_mode() {
        // 120-char Turkish text: 2 UCS-2 segments, 1 GSM-7 segment with Turkish NLI!
        let text = format!("Merhaba ĞğİıŞşÇç! {}", "a".repeat(100));
        let res_none = analyze_sms(&text, &AnalyzeSmsOptions::default());
        assert_eq!(res_none.encoding, "UCS-2");
        assert_eq!(res_none.segment_count, 2);
        let cmp = res_none.nli_comparison.expect("Turkish NLI should recover");
        assert_eq!(cmp.recommended_table, "turkish");
        assert_eq!(cmp.nli_segment_count, 1);
        assert_eq!(cmp.ucs2_segment_count, 2);
        assert_eq!(cmp.saved_segments, 1);

        let res_auto = analyze_sms(
            &text,
            &AnalyzeSmsOptions {
                nli_table: "auto".to_owned(),
                ..Default::default()
            },
        );
        assert!(res_auto.encoding.contains("Turkish"));
        assert_eq!(res_auto.data_coding, 0);
        assert_eq!(res_auto.segment_count, 1);
    }

    #[test]
    fn supports_sar_and_message_payload_split_modes() {
        let long_text = "Hello world! ".repeat(20);
        let sar = analyze_sms(
            &long_text,
            &AnalyzeSmsOptions {
                split_method: "sar".to_owned(),
                ..Default::default()
            },
        );
        assert_eq!(sar.segment_count, 2);
        let sar_tlvs = sar.segments[0].sar_tlvs_hex.as_ref().unwrap();
        assert_eq!(sar_tlvs.sar_msg_ref_num, "02 0C 00 02 00 01");
        assert_eq!(sar_tlvs.sar_total_segments, "02 0E 00 01 02");
        assert_eq!(sar_tlvs.sar_segment_seqnum, "02 0F 00 01 01");

        let payload = analyze_sms(
            &long_text,
            &AnalyzeSmsOptions {
                split_method: "payload".to_owned(),
                ..Default::default()
            },
        );
        assert_eq!(payload.pdu_count, 1);
        assert_eq!(payload.segment_count, 2);
        assert!(payload.segments[0].udh_hex.starts_with("04 24 "));
    }

    #[test]
    fn inspect_address_uses_real_smsg_core_rules() {
        let intl = inspect_address("+628123456789");
        assert_eq!(intl.ton, 1);
        assert_eq!(intl.npi, 1);
        assert_eq!(intl.wire_address, "628123456789");
        assert_eq!(intl.address_type, "international_e164");
        assert!(intl.valid);
        assert!(intl.valid_as_dest);
        assert!(!intl.warnings.is_empty()); // '+' stripping notice

        let alpha = inspect_address("ACME-OTP-01");
        assert_eq!(alpha.ton, 5);
        assert_eq!(alpha.npi, 0);
        assert!(alpha.valid_as_source);
        assert!(!alpha.valid_as_dest);
        assert_eq!(alpha.septet_length, Some(11));

        let bad_alpha = inspect_address("TOO-LONG-SENDER-ID");
        assert_eq!(bad_alpha.ton, 5);
        assert!(!bad_alpha.valid);

        let short_code = inspect_address("9988");
        assert_eq!(short_code.ton, 2);
        assert_eq!(short_code.npi, 1);
        assert_eq!(short_code.address_type, "short_code");
        assert!(short_code.valid);
    }

    #[test]
    fn handles_empty_emoji_force_modes_and_spanish_portuguese_nli() {
        // Empty text
        let empty = analyze_sms("", &AnalyzeSmsOptions::default());
        assert_eq!(empty.segment_count, 0);
        assert_eq!(empty.unit_count, 0);
        assert_eq!(empty.remaining_in_segment, 160);
        assert!(empty.segments.is_empty());

        // Emoji surrogate pair = 2 UTF-16 code units, 1 char
        let emoji = analyze_sms("Hi 🚀", &AnalyzeSmsOptions::default());
        assert_eq!(emoji.encoding, "UCS-2");
        assert_eq!(emoji.char_count, 4);
        assert_eq!(emoji.unit_count, 5); // H, i, ' ', high surrogate, low surrogate
        assert_eq!(emoji.cost_bombs.len(), 1);
        assert!(emoji.cost_bombs[0].gsm7_suggestion.is_none());
        assert!(!emoji.sanitized.fully_gsm7);

        // Force UCS-2 on ASCII
        let forced_ucs2 = analyze_sms(
            "Hello",
            &AnalyzeSmsOptions {
                force_encoding: "ucs2".to_owned(),
                ..Default::default()
            },
        );
        assert_eq!(forced_ucs2.encoding, "UCS-2");
        assert_eq!(forced_ucs2.data_coding, 8);
        assert_eq!(forced_ucs2.single_limit, 70);

        // Force GSM-7 lossy
        let forced_gsm7 = analyze_sms(
            "Hello\u{2019}s",
            &AnalyzeSmsOptions {
                force_encoding: "gsm7".to_owned(),
                ..Default::default()
            },
        );
        assert_eq!(forced_gsm7.encoding, "GSM-7");
        assert_eq!(forced_gsm7.data_coding, 0);
        assert_eq!(forced_gsm7.segments[0].text, "Hello?s");

        // Spanish NLI recovery
        let es = format!("¡Hola! Mañana será un buen día. {}", "a".repeat(80));
        let es_res = analyze_sms(&es, &AnalyzeSmsOptions::default());
        let es_cmp = es_res.nli_comparison.expect("Spanish NLI should match");
        assert_eq!(es_cmp.recommended_table, "spanish");
        assert_eq!(es_cmp.nli_segment_count, 1);

        // Portuguese NLI recovery
        let pt = format!("Olá! Promoção disponível até amanhã. {}", "a".repeat(80));
        let pt_res = analyze_sms(&pt, &AnalyzeSmsOptions::default());
        let pt_cmp = pt_res.nli_comparison.expect("Portuguese NLI should match");
        assert_eq!(pt_cmp.recommended_table, "portuguese");
        assert_eq!(pt_cmp.nli_segment_count, 1);

        // JSON entrypoint round-trip
        let json_str = analyze_sms_json("Hello\u{00A0}world\u{2014}test\u{2026}", "{}");
        let parsed: AnalyzeSmsResult = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed.cost_bombs.len(), 3);
        assert!(parsed.sanitized.fully_gsm7);
        assert_eq!(parsed.sanitized.text, "Hello world-test...");
    }

    #[test]
    fn overflow_cost_and_over_255_segments_and_input_cap_are_guarded() {
        // Cost overflow (`1e308 * 10`) yields `None` + warning instead of Infinity -> JSON `null`.
        let res = analyze_sms(
            "Hello world",
            &AnalyzeSmsOptions {
                cost_per_segment: Some(1e308),
                monthly_volume: Some(10),
                ..Default::default()
            },
        );
        assert!(res.cost_estimate.is_none());
        assert!(!res.warnings.is_empty());

        // >255 segments surfaces a truncation warning.
        let long_text = "A".repeat(40_000);
        let long_res = analyze_sms(&long_text, &AnalyzeSmsOptions::default());
        assert!(
            long_res.warnings.iter().any(|w| w.contains("255")),
            "expected >255 segment warning, got {:?}",
            long_res.warnings
        );

        // Input exceeding MAX_SMS_INPUT_CHARS is safely truncated with warning.
        let huge_text = "A".repeat(MAX_SMS_INPUT_CHARS + 100);
        let huge_res = analyze_sms(&huge_text, &AnalyzeSmsOptions::default());
        assert_eq!(huge_res.char_count, MAX_SMS_INPUT_CHARS);
        assert!(
            huge_res.warnings.iter().any(|w| w.contains("truncated")),
            "expected truncation warning, got {:?}",
            huge_res.warnings
        );
    }
}
