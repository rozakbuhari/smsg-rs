//! Multipart SMS segmentation for SMPP (SAR TLVs and 8-bit UDH).
//!
//! Preserves atomic multi-byte tokens across segment boundaries:
//! - GSM-7 (`data_coding == 0`): never splits a 2-byte `0x1B <ext>` escape pair.
//! - UTF-16BE (`data_coding == 8`): never splits a 2-byte code unit or a 4-byte surrogate pair.

use crate::coding::normalize_inbound_data_coding;
use crate::gsm0338::GSM7_ESC;
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

/// SMPP `esm_class` UDHI bit (User Data Header Indicator).
pub const ESM_CLASS_UDHI: u8 = 0x40;

/// Multipart segmentation strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitMethod {
    /// Segmentation and Reassembly via SMPP optional TLVs (`sar_msg_ref_num`,
    /// `sar_total_segments`, `sar_segment_seqnum`).
    Sar,
    /// 8-bit concatenation User Data Header (`05 00 03 <ref> <total> <seq>`)
    /// prepended to `short_message` with `esm_class |= 0x40`.
    Udh8,
}

/// A single outbound SMPP segment produced by [`split_sms`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsSegment {
    pub payload: Bytes,
    pub esm_class: u8,
    pub registered_delivery: u8,
    pub sar_ref: Option<u16>,
    pub sar_total: Option<u8>,
    pub sar_seq: Option<u8>,
    pub more_messages_to_send: Option<u8>,
}

/// Return `(max_single_len, multipart_slice_len)` in bytes for `data_coding`.
///
/// - 7-bit (`0`, `1`): `(160, 153)`
/// - 8-bit (`2`, `3`, `4`, `6`, `7`, `10`): `(140, 134)`
/// - 16-bit (`5`, `8`, `9`, `13`, `14`): `(140, 134)` (70 / 67 UTF-16 code units)
#[inline]
pub const fn segment_limits(data_coding: u8) -> (usize, usize) {
    match normalize_inbound_data_coding(data_coding) {
        0 | 1 => (160, 153),
        2..=10 | 13 | 14 => (140, 134),
        _ => (140, 134),
    }
}

/// Split an encoded SMS payload into one or more SMPP segments.
///
/// - If `payload.len() <= max_single_len`, returns a single segment with no UDH/SAR.
/// - Otherwise splits into chunks respecting atomic GSM-7 `0x1B` escape pairs
///   (`data_coding == 0`) and UTF-16BE code units / surrogate pairs (`data_coding == 8`).
/// - Truncates excess parts beyond `max_parts` (clamped to `1..=255`).
/// - Sets `registered_delivery` on the **last segment only** (`0` on earlier segments).
/// - For `SplitMethod::Udh8`, prepends `[0x05, 0x00, 0x03, ref_u8, total, seq]`,
///   sets `esm_class |= 0x40`, and sets `more_messages_to_send = Some(1)` on `1..N-1`
///   and `Some(0)` on `N`.
pub fn split_sms(
    payload: Bytes,
    data_coding: u8,
    method: SplitMethod,
    ref_num: u16,
    base_esm_class: u8,
    registered_delivery: u8,
    max_parts: usize,
) -> Vec<SmsSegment> {
    let normalized_dc = normalize_inbound_data_coding(data_coding);
    let (max_single, slice_len) = segment_limits(normalized_dc);

    if payload.len() <= max_single {
        return vec![SmsSegment {
            payload,
            esm_class: base_esm_class,
            registered_delivery,
            sar_ref: None,
            sar_total: None,
            sar_seq: None,
            more_messages_to_send: None,
        }];
    }

    let effective_max = max_parts.clamp(1, 255);
    let mut ranges = compute_chunk_ranges(&payload, normalized_dc, slice_len, effective_max);

    if ranges.len() > effective_max {
        ranges.truncate(effective_max);
    }

    // If truncated to a single part, emit as a single non-multipart SMS.
    if ranges.len() == 1 {
        let (start, end) = ranges[0];
        return vec![SmsSegment {
            payload: payload.slice(start..end),
            esm_class: base_esm_class,
            registered_delivery,
            sar_ref: None,
            sar_total: None,
            sar_seq: None,
            more_messages_to_send: None,
        }];
    }

    let total = ranges.len() as u8;
    let mut segments = Vec::with_capacity(ranges.len());

    for (idx, (start, end)) in ranges.into_iter().enumerate() {
        let seq = (idx + 1) as u8;
        let is_last = seq == total;
        let reg_dlr = if is_last { registered_delivery } else { 0 };
        let more = Some(if is_last { 0 } else { 1 });

        match method {
            SplitMethod::Udh8 => {
                let mut buf = BytesMut::with_capacity(6 + (end - start));
                buf.put_slice(&[0x05, 0x00, 0x03, (ref_num & 0xFF) as u8, total, seq]);
                buf.put_slice(&payload[start..end]);
                segments.push(SmsSegment {
                    payload: buf.freeze(),
                    esm_class: base_esm_class | ESM_CLASS_UDHI,
                    registered_delivery: reg_dlr,
                    sar_ref: None,
                    sar_total: None,
                    sar_seq: None,
                    more_messages_to_send: more,
                });
            }
            SplitMethod::Sar => {
                segments.push(SmsSegment {
                    payload: payload.slice(start..end),
                    esm_class: base_esm_class,
                    registered_delivery: reg_dlr,
                    sar_ref: Some(ref_num),
                    sar_total: Some(total),
                    sar_seq: Some(seq),
                    more_messages_to_send: more,
                });
            }
        }
    }

    segments
}

fn compute_chunk_ranges(
    payload: &[u8],
    normalized_dc: u8,
    slice_len: usize,
    max_parts: usize,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::with_capacity((payload.len().div_ceil(slice_len)).min(max_parts));
    let mut start = 0usize;
    let mut cur = 0usize;

    match normalized_dc {
        0 => {
            // GSM-7 unpacked: keep 2-byte [0x1B, ext] escape pairs together.
            while cur < payload.len() {
                let token_len = if payload[cur] == GSM7_ESC && cur + 1 < payload.len() {
                    2
                } else {
                    1
                };
                if (cur - start) + token_len > slice_len && cur > start {
                    ranges.push((start, cur));
                    if ranges.len() >= max_parts {
                        return ranges;
                    }
                    start = cur;
                }
                cur += token_len;
            }
        }
        8 => {
            // UTF-16BE: keep 2-byte code units and 4-byte surrogate pairs together.
            while cur < payload.len() {
                let token_len = utf16be_token_len(payload, cur);
                if (cur - start) + token_len > slice_len && cur > start {
                    ranges.push((start, cur));
                    if ranges.len() >= max_parts {
                        return ranges;
                    }
                    start = cur;
                }
                cur += token_len;
            }
        }
        _ => {
            while start < payload.len() {
                let end = (start + slice_len).min(payload.len());
                ranges.push((start, end));
                if ranges.len() >= max_parts {
                    return ranges;
                }
                start = end;
            }
            return ranges;
        }
    }

    if start < payload.len() && ranges.len() < max_parts {
        ranges.push((start, payload.len()));
    }
    ranges
}

#[inline]
fn utf16be_token_len(payload: &[u8], pos: usize) -> usize {
    if pos + 2 > payload.len() {
        return payload.len() - pos;
    }
    let unit = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    if (0xD800..=0xDBFF).contains(&unit) && pos + 4 <= payload.len() {
        let low = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
        if (0xDC00..=0xDFFF).contains(&low) {
            return 4;
        }
    }
    2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coding::{decode_text, encode_text};
    use proptest::prelude::*;

    #[test]
    fn single_segment_not_split() {
        let payload = encode_text(&"A".repeat(160), 0).unwrap();
        let segs = split_sms(payload.clone(), 0, SplitMethod::Udh8, 7, 0x03, 1, 10);
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].payload, payload);
        assert_eq!(segs[0].esm_class, 0x03);
        assert_eq!(segs[0].registered_delivery, 1);
        assert_eq!(segs[0].sar_ref, None);
        assert_eq!(segs[0].more_messages_to_send, None);
    }

    #[test]
    fn gsm7_escape_pair_never_split_at_boundary() {
        // 152 'A's + '€' (2 septets: 0x1B 0x65) + 10 'B's = 164 septets (> 160).
        // Segment 1 must be 152 bytes (ending before 0x1B), segment 2 starts with 0x1B 0x65.
        let text = format!("{}€{}", "A".repeat(152), "B".repeat(10));
        let payload = encode_text(&text, 0).unwrap();
        assert_eq!(payload.len(), 164);

        let segs = split_sms(payload, 0, SplitMethod::Udh8, 0x42, 0x03, 1, 10);
        assert_eq!(segs.len(), 2);

        // Segment 1: 6-byte UDH + 152 bytes
        assert_eq!(segs[0].payload.len(), 6 + 152);
        assert_eq!(&segs[0].payload[..6], &[0x05, 0x00, 0x03, 0x42, 2, 1]);
        assert_eq!(segs[0].esm_class, 0x43);
        assert_eq!(segs[0].registered_delivery, 0);
        assert_eq!(segs[0].more_messages_to_send, Some(1));

        // Segment 2: 6-byte UDH + 12 bytes starting with 0x1B 0x65 ('€')
        assert_eq!(segs[1].payload.len(), 6 + 12);
        assert_eq!(&segs[1].payload[..6], &[0x05, 0x00, 0x03, 0x42, 2, 2]);
        assert_eq!(&segs[1].payload[6..8], &[0x1B, 0x65]);
        assert_eq!(segs[1].registered_delivery, 1);
        assert_eq!(segs[1].more_messages_to_send, Some(0));

        // Reassembled text matches original exactly
        let mut reassembled = Vec::new();
        for seg in &segs {
            reassembled.extend_from_slice(&seg.payload[6..]);
        }
        assert_eq!(decode_text(&reassembled, 0), text);
    }

    #[test]
    fn utf16be_surrogate_pair_never_split_at_boundary() {
        // 66 BMP chars (132 bytes) + '😀' (4 bytes surrogate pair) + 10 BMP chars (20 bytes) = 156 bytes (> 140).
        // Segment 1 must be 132 bytes (66 chars), segment 2 starts with the 4-byte surrogate pair.
        let text = format!("{}😀{}", "Ж".repeat(66), "Ω".repeat(10));
        let payload = encode_text(&text, 8).unwrap();
        assert_eq!(payload.len(), 156);

        let segs = split_sms(payload, 8, SplitMethod::Sar, 0x1234, 0x00, 1, 10);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].payload.len(), 132);
        assert_eq!(segs[0].sar_ref, Some(0x1234));
        assert_eq!(segs[0].sar_total, Some(2));
        assert_eq!(segs[0].sar_seq, Some(1));
        assert_eq!(segs[0].registered_delivery, 0);

        assert_eq!(segs[1].payload.len(), 24);
        assert_eq!(segs[1].sar_ref, Some(0x1234));
        assert_eq!(segs[1].sar_total, Some(2));
        assert_eq!(segs[1].sar_seq, Some(2));
        assert_eq!(segs[1].registered_delivery, 1);

        // Each segment independently decodes without replacement characters!
        assert!(!decode_text(&segs[0].payload, 8).contains('\u{FFFD}'));
        assert!(!decode_text(&segs[1].payload, 8).contains('\u{FFFD}'));

        let combined = format!(
            "{}{}",
            decode_text(&segs[0].payload, 8),
            decode_text(&segs[1].payload, 8)
        );
        assert_eq!(combined, text);
    }

    #[test]
    fn max_parts_truncates_excess_and_sets_dlr_on_last() {
        let payload = encode_text(&"X".repeat(600), 0).unwrap();
        let segs = split_sms(payload, 0, SplitMethod::Udh8, 9, 0x00, 1, 3);
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].registered_delivery, 0);
        assert_eq!(segs[1].registered_delivery, 0);
        assert_eq!(segs[2].registered_delivery, 1);
        assert_eq!(segs[2].payload[4], 3); // total = 3
        assert_eq!(segs[2].payload[5], 3); // seq = 3
        assert_eq!(segs[2].more_messages_to_send, Some(0));
    }

    proptest! {
        #[test]
        fn prop_gsm7_split_never_breaks_escapes(
            chars in proptest::collection::vec(prop_oneof![Just('A'), Just('€'), Just('{'), Just('~')], 161..500)
        ) {
            let text: String = chars.into_iter().collect();
            let payload = encode_text(&text, 0).unwrap();
            let segs = split_sms(payload, 0, SplitMethod::Sar, 1, 0, 1, 20);
            let mut decoded = String::new();
            for seg in &segs {
                prop_assert!(seg.payload.len() <= 153);
                // Must never end on an unpaired 0x1B escape
                let d = decode_text(&seg.payload, 0);
                prop_assert!(!d.contains(crate::gsm0338::NBSP));
                decoded.push_str(&d);
            }
            prop_assert_eq!(decoded, text);
        }

        #[test]
        fn prop_utf16_split_never_breaks_surrogates(
            chars in proptest::collection::vec(prop_oneof![Just('a'), Just('中'), Just('😀'), Just('🚀')], 71..250)
        ) {
            let text: String = chars.into_iter().collect();
            let payload = encode_text(&text, 8).unwrap();
            let segs = split_sms(payload, 8, SplitMethod::Sar, 2, 0, 1, 20);
            let mut decoded = String::new();
            for seg in &segs {
                prop_assert!(seg.payload.len() <= 134);
                prop_assert_eq!(seg.payload.len() % 2, 0);
                let d = decode_text(&seg.payload, 8);
                prop_assert!(!d.contains(char::REPLACEMENT_CHARACTER));
                decoded.push_str(&d);
            }
            prop_assert_eq!(decoded, text);
        }
    }
}
