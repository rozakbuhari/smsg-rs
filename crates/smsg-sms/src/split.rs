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
    /// 16-bit concatenation User Data Header (`06 08 04 <ref_hi> <ref_lo> <total> <seq>`)
    /// prepended to `short_message` with `esm_class |= 0x40`.
    Udh16,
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
/// - Preserves and merges existing UDH IEIs when `base_esm_class` already has `UDHI` (`0x40`).
/// - Respects atomic multi-byte tokens across segment boundaries:
///   - GSM-7 (`0`): 2-byte `0x1B <ext>` escape pairs.
///   - UTF-16BE (`8`): 2-byte code units and 4-byte surrogate pairs.
///   - Shift_JIS (`5`/`9`), ISO-2022-JP (`10`, with shift state reset/re-entry),
///     EUC-JP (`13`), and EUC-KR (`14`): multi-byte CJK character boundaries.
/// - When `max_parts == 1`, truncates cleanly to `max_single` (`160`/`140`), NOT `slice_len` (`153`/`134`).
/// - Avoids emitting concatenation reference number `0x00` (maps `0` to `1`).
/// - Sets `registered_delivery` on the **last segment only** (`0` on earlier segments).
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
    let (max_single, _default_slice_len) = segment_limits(normalized_dc);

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

    // If `base_esm_class` already has UDHI (0x40), separate the existing UDH IEIs from the user body
    // so concatenation IEIs are merged into a single UDH rather than prepending a duplicate UDH.
    let (existing_ieis, body): (&[u8], Bytes) =
        if (base_esm_class & ESM_CLASS_UDHI) != 0 && !payload.is_empty() {
            let udhl = payload[0] as usize;
            if let Some(udh_end) = 1usize.checked_add(udhl)
                && udh_end <= payload.len()
            {
                (&payload[1..udh_end], payload.slice(udh_end..))
            } else {
                (&[], payload.clone())
            }
        } else {
            (&[], payload.clone())
        };

    let has_existing_udh = !existing_ieis.is_empty();
    let existing_udh_total = if has_existing_udh {
        1 + existing_ieis.len()
    } else {
        0
    };

    let effective_max = max_parts.clamp(1, 255);
    if effective_max == 1 {
        let single_body_limit = if has_existing_udh {
            body_limit_with_udh(normalized_dc, existing_udh_total)
        } else {
            max_single
        };
        let chunks = compute_chunks(&body, normalized_dc, single_body_limit, 1);
        let chunk = chunks.into_iter().next().unwrap_or_default();
        let out_payload = if has_existing_udh {
            let mut buf = BytesMut::with_capacity(existing_udh_total + chunk.len());
            buf.put_u8(existing_ieis.len() as u8);
            buf.put_slice(existing_ieis);
            buf.put_slice(&chunk);
            buf.freeze()
        } else {
            chunk
        };
        return vec![SmsSegment {
            payload: out_payload,
            esm_class: base_esm_class,
            registered_delivery,
            sar_ref: None,
            sar_total: None,
            sar_seq: None,
            more_messages_to_send: None,
        }];
    }

    let concat_iei_len = match method {
        SplitMethod::Udh8 => 5usize,  // 00 03 <ref> <total> <seq>
        SplitMethod::Udh16 => 6usize, // 08 04 <ref_hi> <ref_lo> <total> <seq>
        SplitMethod::Sar => 0usize,
    };

    let per_seg_udh_total = match method {
        SplitMethod::Udh8 | SplitMethod::Udh16 => 1 + concat_iei_len + existing_ieis.len(),
        SplitMethod::Sar => existing_udh_total,
    };

    let slice_len = if per_seg_udh_total > 0 {
        body_limit_with_udh(normalized_dc, per_seg_udh_total)
    } else {
        segment_limits(normalized_dc).1
    };

    let mut chunks = compute_chunks(&body, normalized_dc, slice_len, effective_max);
    if chunks.len() > effective_max {
        chunks.truncate(effective_max);
    }

    // If truncated or collapsed to a single part, emit as a single non-multipart SMS.
    if chunks.len() <= 1 {
        let chunk = chunks.into_iter().next().unwrap_or_default();
        let out_payload = if has_existing_udh {
            let mut buf = BytesMut::with_capacity(existing_udh_total + chunk.len());
            buf.put_u8(existing_ieis.len() as u8);
            buf.put_slice(existing_ieis);
            buf.put_slice(&chunk);
            buf.freeze()
        } else {
            chunk
        };
        return vec![SmsSegment {
            payload: out_payload,
            esm_class: base_esm_class,
            registered_delivery,
            sar_ref: None,
            sar_total: None,
            sar_seq: None,
            more_messages_to_send: None,
        }];
    }

    let total = chunks.len() as u8;
    let effective_ref16 = if ref_num == 0 { 1 } else { ref_num };
    let effective_ref8 = {
        let r = (ref_num & 0xFF) as u8;
        if r == 0 { 1 } else { r }
    };

    let mut segments = Vec::with_capacity(chunks.len());

    for (idx, chunk) in chunks.into_iter().enumerate() {
        let seq = (idx + 1) as u8;
        let is_last = seq == total;
        let reg_dlr = if is_last { registered_delivery } else { 0 };
        let more = Some(if is_last { 0 } else { 1 });

        match method {
            SplitMethod::Udh8 => {
                let udhl = (5 + existing_ieis.len()).min(u8::MAX as usize) as u8;
                let mut buf = BytesMut::with_capacity(1 + (udhl as usize) + chunk.len());
                buf.put_u8(udhl);
                buf.put_slice(&[0x00, 0x03, effective_ref8, total, seq]);
                buf.put_slice(existing_ieis);
                buf.put_slice(&chunk);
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
            SplitMethod::Udh16 => {
                let udhl = (6 + existing_ieis.len()).min(u8::MAX as usize) as u8;
                let [ref_hi, ref_lo] = effective_ref16.to_be_bytes();
                let mut buf = BytesMut::with_capacity(1 + (udhl as usize) + chunk.len());
                buf.put_u8(udhl);
                buf.put_slice(&[0x08, 0x04, ref_hi, ref_lo, total, seq]);
                buf.put_slice(existing_ieis);
                buf.put_slice(&chunk);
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
                let out_payload = if has_existing_udh {
                    let mut buf = BytesMut::with_capacity(existing_udh_total + chunk.len());
                    buf.put_u8(existing_ieis.len() as u8);
                    buf.put_slice(existing_ieis);
                    buf.put_slice(&chunk);
                    buf.freeze()
                } else {
                    chunk
                };
                segments.push(SmsSegment {
                    payload: out_payload,
                    esm_class: base_esm_class,
                    registered_delivery: reg_dlr,
                    sar_ref: Some(effective_ref16),
                    sar_total: Some(total),
                    sar_seq: Some(seq),
                    more_messages_to_send: more,
                });
            }
        }
    }

    segments
}

#[inline]
fn body_limit_with_udh(normalized_dc: u8, udh_total_bytes: usize) -> usize {
    let remaining_octets = 140usize.saturating_sub(udh_total_bytes);
    match normalized_dc {
        0 | 1 => ((remaining_octets * 8) / 7).max(4),
        _ => remaining_octets.max(4),
    }
}

fn compute_chunks(
    payload: &Bytes,
    normalized_dc: u8,
    slice_len: usize,
    max_parts: usize,
) -> Vec<Bytes> {
    if normalized_dc == 10 {
        return split_iso_2022_jp_chunks(payload, slice_len, max_parts);
    }

    let ranges = compute_chunk_ranges(payload, normalized_dc, slice_len, max_parts);
    ranges
        .into_iter()
        .map(|(start, end)| payload.slice(start..end))
        .collect()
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
        5 | 9 => {
            // Shift_JIS: keep 2-byte characters together.
            while cur < payload.len() {
                let token_len = shift_jis_token_len(payload, cur);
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
        13 => {
            // EUC-JP (JIS X 0208 + JIS X 0212): keep 2-byte and 3-byte sequences together.
            while cur < payload.len() {
                let token_len = euc_jp_token_len(payload, cur);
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
        14 => {
            // EUC-KR: keep 2-byte Hangul/Hanja characters together.
            while cur < payload.len() {
                let token_len = euc_kr_token_len(payload, cur);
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

/// Splits an ISO-2022-JP byte stream into self-contained segments `<= slice_len` bytes,
/// never splitting a 3-byte ESC shift sequence or 2-byte Kanji character, and properly
/// emitting `ESC ( B` at the end of a segment in Kanji mode and `ESC $ B` at the start
/// of the next segment.
fn split_iso_2022_jp_chunks(payload: &[u8], slice_len: usize, max_parts: usize) -> Vec<Bytes> {
    const ESC_TO_KANJI: [u8; 3] = [0x1B, b'$', b'B'];
    const ESC_TO_ASCII: [u8; 3] = [0x1B, b'(', b'B'];

    let mut chunks = Vec::with_capacity(payload.len().div_ceil(slice_len).min(max_parts));
    let mut current: Vec<u8> = Vec::with_capacity(slice_len);
    let mut stream_in_kanji = false;
    let mut chunk_in_kanji = false;
    let mut active_kanji_esc = ESC_TO_KANJI;
    let mut pos = 0usize;

    while pos < payload.len() {
        // Parse next ISO-2022-JP token (3-byte escape sequence, 2-byte kanji, or 1-byte ASCII).
        if payload[pos] == 0x1B && pos + 3 <= payload.len() {
            let esc = [payload[pos], payload[pos + 1], payload[pos + 2]];
            pos += 3;
            match (esc[1], esc[2]) {
                (b'$', b'B') | (b'$', b'@') => {
                    stream_in_kanji = true;
                    active_kanji_esc = esc;
                    // Avoid redundant shift if chunk is already in Kanji mode.
                    if !chunk_in_kanji {
                        // Ensure room for ESC + at least 2-byte char + closing ESC (B (8 bytes).
                        if !current.is_empty() && current.len() + 8 > slice_len {
                            chunks.push(Bytes::from(std::mem::take(&mut current)));
                            if chunks.len() >= max_parts {
                                return chunks;
                            }
                        }
                        current.extend_from_slice(&esc);
                        chunk_in_kanji = true;
                    }
                }
                (b'(', b'B') | (b'(', b'J') => {
                    stream_in_kanji = false;
                    if chunk_in_kanji {
                        current.extend_from_slice(&esc);
                        chunk_in_kanji = false;
                    }
                }
                _ => {
                    let close_overhead = if chunk_in_kanji { 3 } else { 0 };
                    if !current.is_empty() && current.len() + 3 + close_overhead > slice_len {
                        if chunk_in_kanji {
                            current.extend_from_slice(&ESC_TO_ASCII);
                            chunk_in_kanji = false;
                        }
                        chunks.push(Bytes::from(std::mem::take(&mut current)));
                        if chunks.len() >= max_parts {
                            return chunks;
                        }
                    }
                    current.extend_from_slice(&esc);
                }
            }
            continue;
        }

        let token_len = if stream_in_kanji && pos + 2 <= payload.len() {
            2
        } else {
            1
        };
        let token = &payload[pos..pos + token_len];
        pos += token_len;

        if stream_in_kanji && !chunk_in_kanji {
            // Need ESC_TO_KANJI + token + ESC_TO_ASCII.
            if !current.is_empty() && current.len() + 3 + token_len + 3 > slice_len {
                chunks.push(Bytes::from(std::mem::take(&mut current)));
                if chunks.len() >= max_parts {
                    return chunks;
                }
            }
            current.extend_from_slice(&active_kanji_esc);
            chunk_in_kanji = true;
        }

        let close_overhead = if chunk_in_kanji { 3 } else { 0 };
        if !current.is_empty() && current.len() + token_len + close_overhead > slice_len {
            if chunk_in_kanji {
                current.extend_from_slice(&ESC_TO_ASCII);
                chunk_in_kanji = false;
            }
            chunks.push(Bytes::from(std::mem::take(&mut current)));
            if chunks.len() >= max_parts {
                return chunks;
            }
            if stream_in_kanji {
                current.extend_from_slice(&active_kanji_esc);
                chunk_in_kanji = true;
            }
        }
        current.extend_from_slice(token);
    }

    if !current.is_empty() && chunks.len() < max_parts {
        if chunk_in_kanji {
            current.extend_from_slice(&ESC_TO_ASCII);
        }
        chunks.push(Bytes::from(current));
    }

    chunks
}

#[inline]
fn shift_jis_token_len(payload: &[u8], pos: usize) -> usize {
    let b = payload[pos];
    if matches!(b, 0x81..=0x9F | 0xE0..=0xFC) && pos + 1 < payload.len() {
        2
    } else {
        1
    }
}

#[inline]
fn euc_jp_token_len(payload: &[u8], pos: usize) -> usize {
    let b = payload[pos];
    if b == 0x8F && pos + 2 < payload.len() {
        3
    } else if (b == 0x8E || b >= 0xA1) && pos + 1 < payload.len() {
        2
    } else {
        1
    }
}

#[inline]
fn euc_kr_token_len(payload: &[u8], pos: usize) -> usize {
    if payload[pos] >= 0x80 && pos + 1 < payload.len() {
        2
    } else {
        1
    }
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

    #[test]
    fn max_parts_one_uses_max_single_160_and_140() {
        let gsm_payload = encode_text(&"A".repeat(200), 0).unwrap();
        let gsm_segs = split_sms(gsm_payload, 0, SplitMethod::Udh8, 1, 0x00, 1, 1);
        assert_eq!(gsm_segs.len(), 1);
        assert_eq!(gsm_segs[0].payload.len(), 160);

        let ucs_payload = encode_text(&"中".repeat(100), 8).unwrap();
        let ucs_segs = split_sms(ucs_payload, 8, SplitMethod::Sar, 1, 0x00, 1, 1);
        assert_eq!(ucs_segs.len(), 1);
        assert_eq!(ucs_segs[0].payload.len(), 140);
    }

    #[test]
    fn merges_existing_udh_ieis_and_supports_udh16_with_nonzero_ref() {
        // Existing WDP port UDH (7 bytes: 06 05 04 0B 84 23 F0) + 200-byte binary body
        let wdp_iei = [0x05u8, 0x04, 0x0B, 0x84, 0x23, 0xF0];
        let mut payload = Vec::with_capacity(7 + 200);
        payload.push(wdp_iei.len() as u8);
        payload.extend_from_slice(&wdp_iei);
        payload.extend_from_slice(&[0xABu8; 200]);

        // Udh8 with ref_num = 0x0100 (low byte 0x00 -> must become 0x01, never 0x00!)
        let segs8 = split_sms(
            Bytes::from(payload.clone()),
            0x04,
            SplitMethod::Udh8,
            0x0100,
            ESM_CLASS_UDHI,
            1,
            10,
        );
        assert!(segs8.len() >= 2);
        for (i, seg) in segs8.iter().enumerate() {
            assert_eq!(seg.esm_class & ESM_CLASS_UDHI, ESM_CLASS_UDHI);
            // Single merged UDH: UDHL = 5 (concat8) + 6 (WDP) = 11
            assert_eq!(seg.payload[0], 11);
            assert_eq!(&seg.payload[1..4], &[0x00, 0x03, 0x01]); // ref = 0x01 (non-zero!)
            assert_eq!(seg.payload[4], segs8.len() as u8);
            assert_eq!(seg.payload[5], (i + 1) as u8);
            assert_eq!(&seg.payload[6..12], &wdp_iei);
            assert!(seg.payload.len() <= 140);
        }

        // Udh16 with ref_num = 0 -> must become 1, and header is [12, 08, 04, 00, 01, total, seq, wdp...]
        let segs16 = split_sms(
            Bytes::from(payload),
            0x04,
            SplitMethod::Udh16,
            0,
            ESM_CLASS_UDHI,
            1,
            10,
        );
        assert!(segs16.len() >= 2);
        assert_eq!(segs16[0].payload[0], 12);
        assert_eq!(&segs16[0].payload[1..5], &[0x08, 0x04, 0x00, 0x01]);
        assert_eq!(&segs16[0].payload[7..13], &wdp_iei);
    }

    #[test]
    fn cjk_multibyte_splits_preserve_char_boundaries_and_shift_state() {
        // Shift_JIS (dc=5), ISO-2022-JP (dc=10), EUC-JP (dc=13), EUC-KR (dc=14)
        let cases = [
            (5u8, format!("A{}", "日本語テスト".repeat(20))),
            (10u8, format!("Hi{}End", "日本語漢字".repeat(20))),
            (13u8, format!("A{}", "日本語テスト".repeat(20))),
            (14u8, format!("A{}", "안녕하세요테스트".repeat(20))),
        ];
        for (dc, text) in cases {
            let encoded = encode_text(&text, dc).unwrap();
            assert!(encoded.len() > 140);
            let segs = split_sms(encoded, dc, SplitMethod::Sar, 42, 0x00, 1, 20);
            assert!(segs.len() >= 2, "dc={dc} expected multipart");
            let mut combined = String::new();
            for seg in &segs {
                assert!(seg.payload.len() <= 134, "dc={dc} exceeded 134 bytes");
                let part = decode_text(&seg.payload, dc);
                assert!(
                    !part.contains(char::REPLACEMENT_CHARACTER),
                    "dc={dc} split mid-character: {part:?}"
                );
                combined.push_str(&part);
            }
            assert_eq!(combined, text, "dc={dc} roundtrip mismatch");
        }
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
