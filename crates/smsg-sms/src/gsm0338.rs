//! Clean-room 3GPP TS 23.038 7-bit default alphabet, extension table,
//! and 7-bit septet packing/unpacking with UDH fill-bit alignment.

use crate::coding::SmsEncodingError;

/// Escape septet introducing the 3GPP TS 23.038 extension table.
pub const GSM7_ESC: u8 = 0x1B;

/// Replacement septet (`'?'`) used in lossy (`replace = true`) mode.
pub const GSM7_REPLACEMENT: u8 = 0x3F;

/// Non-breaking space returned when decoding an unknown `0x1B` escape sequence.
pub const NBSP: char = '\u{00A0}';

/// 3GPP TS 23.038 7-bit default alphabet basic character set (`0x00..=0x7F`).
/// Index `0x1B` is the escape code and is represented as `NBSP` if decoded alone.
#[rustfmt::skip]
pub const GSM0338_BASIC: [char; 128] = [
    // 0x00..0x0F
    '@',      '\u{00A3}', '$',      '\u{00A5}', '\u{00E8}', '\u{00E9}', '\u{00F9}', '\u{00EC}',
    '\u{00F2}', '\u{00C7}', '\n',     '\u{00D8}', '\u{00F8}', '\r',     '\u{00C5}', '\u{00E5}',
    // 0x10..0x1F
    '\u{0394}', '_',      '\u{03A6}', '\u{0393}', '\u{039B}', '\u{03A9}', '\u{03A0}', '\u{03A8}',
    '\u{03A3}', '\u{0398}', '\u{039E}', NBSP,       '\u{00C6}', '\u{00E6}', '\u{00DF}', '\u{00C9}',
    // 0x20..0x2F
    ' ',      '!',      '"',      '#',      '\u{00A4}', '%',      '&',      '\'',
    '(',      ')',      '*',      '+',      ',',      '-',      '.',      '/',
    // 0x30..0x3F
    '0',      '1',      '2',      '3',      '4',      '5',      '6',      '7',
    '8',      '9',      ':',      ';',      '<',      '=',      '>',      '?',
    // 0x40..0x4F
    '\u{00A1}', 'A',      'B',      'C',      'D',      'E',      'F',      'G',
    'H',      'I',      'J',      'K',      'L',      'M',      'N',      'O',
    // 0x50..0x5F
    'P',      'Q',      'R',      'S',      'T',      'U',      'V',      'W',
    'X',      'Y',      'Z',      '\u{00C4}', '\u{00D6}', '\u{00D1}', '\u{00DC}', '\u{00A7}',
    // 0x60..0x6F
    '\u{00BF}', 'a',      'b',      'c',      'd',      'e',      'f',      'g',
    'h',      'i',      'j',      'k',      'l',      'm',      'n',      'o',
    // 0x70..0x7F
    'p',      'q',      'r',      's',      't',      'u',      'v',      'w',
    'x',      'y',      'z',      '\u{00E4}', '\u{00F6}', '\u{00F1}', '\u{00FC}', '\u{00E0}',
];

/// Map a 3GPP TS 23.038 extension byte (following `0x1B`) to its Unicode scalar.
#[inline]
pub const fn decode_extension_byte(b: u8) -> Option<char> {
    match b {
        0x0A => Some('\x0C'),
        0x14 => Some('^'),
        0x28 => Some('{'),
        0x29 => Some('}'),
        0x2F => Some('\\'),
        0x3C => Some('['),
        0x3D => Some('~'),
        0x3E => Some(']'),
        0x40 => Some('|'),
        0x65 => Some('\u{20AC}'), // '€'
        _ => None,
    }
}

/// Encode a single Unicode character into either 1 basic septet or 2 (`0x1B`, ext) septets.
#[inline]
const fn encode_char_strict(ch: char) -> Option<(u8, Option<u8>)> {
    // Fast path for common ASCII range that matches GSM 03.38 1:1.
    match ch {
        ' ' | '!' | '"' | '#' | '%'..='?' | 'A'..='Z' | 'a'..='z' => {
            return Some((ch as u8, None));
        }
        _ => {}
    }

    match ch {
        // Basic table non-ASCII / remapped ASCII
        '@' => Some((0x00, None)),
        '\u{00A3}' => Some((0x01, None)), // £
        '$' => Some((0x02, None)),
        '\u{00A5}' => Some((0x03, None)), // ¥
        '\u{00E8}' => Some((0x04, None)), // è
        '\u{00E9}' => Some((0x05, None)), // é
        '\u{00F9}' => Some((0x06, None)), // ù
        '\u{00EC}' => Some((0x07, None)), // ì
        '\u{00F2}' => Some((0x08, None)), // ò
        '\u{00C7}' => Some((0x09, None)), // Ç
        '\n' => Some((0x0A, None)),
        '\u{00D8}' => Some((0x0B, None)), // Ø
        '\u{00F8}' => Some((0x0C, None)), // ø
        '\r' => Some((0x0D, None)),
        '\u{00C5}' => Some((0x0E, None)), // Å
        '\u{00E5}' => Some((0x0F, None)), // å
        '\u{0394}' => Some((0x10, None)), // Δ
        '_' => Some((0x11, None)),
        '\u{03A6}' => Some((0x12, None)), // Φ
        '\u{0393}' => Some((0x13, None)), // Γ
        '\u{039B}' => Some((0x14, None)), // Λ
        '\u{03A9}' => Some((0x15, None)), // Ω
        '\u{03A0}' => Some((0x16, None)), // Π
        '\u{03A8}' => Some((0x17, None)), // Ψ
        '\u{03A3}' => Some((0x18, None)), // Σ
        '\u{0398}' => Some((0x19, None)), // Θ
        '\u{039E}' => Some((0x1A, None)), // Ξ
        '\u{00C6}' => Some((0x1C, None)), // Æ
        '\u{00E6}' => Some((0x1D, None)), // æ
        '\u{00DF}' => Some((0x1E, None)), // ß
        '\u{00C9}' => Some((0x1F, None)), // É
        '\u{00A4}' => Some((0x24, None)), // ¤
        '\u{00A1}' => Some((0x40, None)), // ¡
        '\u{00C4}' => Some((0x5B, None)), // Ä
        '\u{00D6}' => Some((0x5C, None)), // Ö
        '\u{00D1}' => Some((0x5D, None)), // Ñ
        '\u{00DC}' => Some((0x5E, None)), // Ü
        '\u{00A7}' => Some((0x5F, None)), // §
        '\u{00BF}' => Some((0x60, None)), // ¿
        '\u{00E4}' => Some((0x7B, None)), // ä
        '\u{00F6}' => Some((0x7C, None)), // ö
        '\u{00F1}' => Some((0x7D, None)), // ñ
        '\u{00FC}' => Some((0x7E, None)), // ü
        '\u{00E0}' => Some((0x7F, None)), // à

        // Extension table (0x1B prefix)
        '\x0C' => Some((GSM7_ESC, Some(0x0A))),
        '^' => Some((GSM7_ESC, Some(0x14))),
        '{' => Some((GSM7_ESC, Some(0x28))),
        '}' => Some((GSM7_ESC, Some(0x29))),
        '\\' => Some((GSM7_ESC, Some(0x2F))),
        '[' => Some((GSM7_ESC, Some(0x3C))),
        '~' => Some((GSM7_ESC, Some(0x3D))),
        ']' => Some((GSM7_ESC, Some(0x3E))),
        '|' => Some((GSM7_ESC, Some(0x40))),
        '\u{20AC}' => Some((GSM7_ESC, Some(0x65))), // €

        _ => None,
    }
}

/// Lossy fallback mappings applied only when `replace = true`:
/// - `ç` (U+00E7) -> `0x09` (`Ç`)
/// - Greek capital homoglyphs (`ΑΒΕΗΙΚΜΝΟΡΤΧΥΖ`) -> Latin ASCII equivalents
/// - Any other unmapped char -> `?` (`0x3F`)
#[inline]
const fn encode_char_replace(ch: char) -> u8 {
    match ch {
        '\u{00E7}' => 0x09, // ç -> Ç
        '\u{0391}' => b'A', // Α
        '\u{0392}' => b'B', // Β
        '\u{0395}' => b'E', // Ε
        '\u{0397}' => b'H', // Η
        '\u{0399}' => b'I', // Ι
        '\u{039A}' => b'K', // Κ
        '\u{039C}' => b'M', // Μ
        '\u{039D}' => b'N', // Ν
        '\u{039F}' => b'O', // Ο
        '\u{03A1}' => b'P', // Ρ
        '\u{03A4}' => b'T', // Τ
        '\u{03A7}' => b'X', // Χ
        '\u{03A5}' => b'Y', // Υ
        '\u{0396}' => b'Z', // Ζ
        _ => GSM7_REPLACEMENT,
    }
}

/// Encode UTF-8 text into unpacked GSM 03.38 septets (1 septet per byte,
/// as carried in SMPP `data_coding = 0`).
///
/// When `replace` is `true`, `ç` maps to `0x09`, Greek homoglyph capitals
/// (`ΑΒΕΗΙΚΜΝΟΡΤΧΥΖ`) map to Latin ASCII equivalents, and other unmapped
/// characters map to `?` (`0x3F`).
/// When `replace` is `false`, any unmapped character returns
/// `Err(SmsEncodingError::UnencodableChar)`.
pub fn encode_gsm0338_unpacked(input: &str, replace: bool) -> Result<Vec<u8>, SmsEncodingError> {
    let mut out = Vec::with_capacity(input.len());
    for ch in input.chars() {
        if let Some((b1, b2)) = encode_char_strict(ch) {
            out.push(b1);
            if let Some(ext) = b2 {
                out.push(ext);
            }
        } else if replace {
            out.push(encode_char_replace(ch));
        } else {
            return Err(SmsEncodingError::UnencodableChar(ch, ch as u32));
        }
    }
    Ok(out)
}

/// Decode unpacked GSM 03.38 septets (1 septet per byte) into a UTF-8 `String`.
///
/// Unknown `0x1B <byte>` sequences, a trailing `0x1B`, or out-of-range bytes
/// (`>= 0x80`) decode to U+00A0 (NBSP) or `'\u{FFFD}'` respectively.
pub fn decode_gsm0338_unpacked(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == GSM7_ESC {
            if i + 1 < bytes.len() {
                let next = bytes[i + 1];
                out.push(decode_extension_byte(next).unwrap_or(NBSP));
                i += 2;
            } else {
                out.push(NBSP);
                i += 1;
            }
        } else if (b as usize) < GSM0338_BASIC.len() {
            out.push(GSM0338_BASIC[b as usize]);
            i += 1;
        } else {
            out.push(char::REPLACEMENT_CHARACTER);
            i += 1;
        }
    }
    out
}

/// Pack unpacked 7-bit septets into octets per 3GPP TS 23.038 §6.1.2.1,
/// inserting the exact number of leading fill bits required when preceded
/// by a UDH of `udh_bytes_len` bytes.
pub fn pack_septets(unpacked: &[u8], udh_bytes_len: usize) -> Vec<u8> {
    if unpacked.is_empty() {
        return Vec::new();
    }
    let fill_bits = (7 - ((udh_bytes_len * 8) % 7)) % 7;
    let total_bits = fill_bits + unpacked.len() * 7;
    let total_bytes = total_bits.div_ceil(8);
    let mut out = vec![0u8; total_bytes];

    for (i, &septet) in unpacked.iter().enumerate() {
        let val = septet & 0x7F;
        let bit_pos = fill_bits + i * 7;
        let byte_idx = bit_pos / 8;
        let bit_offset = bit_pos % 8;

        out[byte_idx] |= val << bit_offset;
        if bit_offset > 1 {
            out[byte_idx + 1] |= val >> (8 - bit_offset);
        }
    }
    out
}

/// Unpack 7-bit packed octets into `septet_count` unpacked septets,
/// skipping the leading fill bits corresponding to `udh_bytes_len`.
pub fn unpack_septets(packed: &[u8], septet_count: usize, udh_bytes_len: usize) -> Vec<u8> {
    if septet_count == 0 || packed.is_empty() {
        return Vec::new();
    }
    let fill_bits = (7 - ((udh_bytes_len * 8) % 7)) % 7;
    let mut out = Vec::with_capacity(septet_count);

    for i in 0..septet_count {
        let bit_pos = fill_bits + i * 7;
        let byte_idx = bit_pos / 8;
        let bit_offset = bit_pos % 8;

        if byte_idx >= packed.len() {
            break;
        }
        let low = (packed[byte_idx] >> bit_offset) & 0x7F;
        let septet = if bit_offset > 1 {
            let high = if byte_idx + 1 < packed.len() {
                (packed[byte_idx + 1] << (8 - bit_offset)) & 0x7F
            } else {
                0
            };
            low | high
        } else {
            low
        };
        out.push(septet);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn basic_and_extension_roundtrip() {
        // Every non-ESC basic character roundtrips cleanly.
        for (idx, &ch) in GSM0338_BASIC.iter().enumerate() {
            if idx == GSM7_ESC as usize {
                continue;
            }
            let s = ch.to_string();
            let enc = encode_gsm0338_unpacked(&s, false).expect("basic char must encode");
            assert_eq!(enc, vec![idx as u8], "mismatch at 0x{idx:02X} ({ch:?})");
            assert_eq!(decode_gsm0338_unpacked(&enc), s);
        }

        // Every extension character roundtrips cleanly.
        let ext_pairs = [
            ('\x0C', 0x0A),
            ('^', 0x14),
            ('{', 0x28),
            ('}', 0x29),
            ('\\', 0x2F),
            ('[', 0x3C),
            ('~', 0x3D),
            (']', 0x3E),
            ('|', 0x40),
            ('€', 0x65),
        ];
        for (ch, code) in ext_pairs {
            let s = ch.to_string();
            let enc = encode_gsm0338_unpacked(&s, false).expect("ext char must encode");
            assert_eq!(enc, vec![GSM7_ESC, code]);
            assert_eq!(decode_gsm0338_unpacked(&enc), s);
        }
    }

    #[test]
    fn replace_mode_cedilla_greek_homoglyphs_and_unknown() {
        let input = "çΑΒΕΗΙΚΜΝΟΡΤΧΥΖ😀";
        assert!(encode_gsm0338_unpacked(input, false).is_err());

        let enc = encode_gsm0338_unpacked(input, true).unwrap();
        let dec = decode_gsm0338_unpacked(&enc);
        assert_eq!(dec, "ÇABEHIKMNOPTXYZ?");
    }

    #[test]
    fn unknown_escape_decodes_to_nbsp() {
        assert_eq!(decode_gsm0338_unpacked(&[0x1B, 0x00]), "\u{00A0}");
        assert_eq!(decode_gsm0338_unpacked(&[0x1B, 0x1B]), "\u{00A0}");
        assert_eq!(decode_gsm0338_unpacked(&[0x1B]), "\u{00A0}");
    }

    #[test]
    fn pack_hello_known_vector() {
        let septets = encode_gsm0338_unpacked("Hello", false).unwrap();
        let packed = pack_septets(&septets, 0);
        assert_eq!(packed, vec![0xC8, 0x32, 0x9B, 0xFD, 0x06]);
        assert_eq!(unpack_septets(&packed, septets.len(), 0), septets);
    }

    #[test]
    fn pack_with_6_byte_udh_fill_bit() {
        // 6-byte UDH = 48 bits -> 1 fill bit -> first septet shifted left by 1 bit.
        let septets = vec![0x41, 0x42]; // 'A', 'B'
        let packed = pack_septets(&septets, 6);
        assert_eq!(packed, vec![0x41 << 1, 0x42]);
        assert_eq!(unpack_septets(&packed, septets.len(), 6), septets);
    }

    proptest! {
        #[test]
        fn prop_pack_unpack_roundtrip(
            septets in proptest::collection::vec(0u8..=0x7Fu8, 0..200),
            udh_len in 0usize..16,
        ) {
            let packed = pack_septets(&septets, udh_len);
            let unpacked = unpack_septets(&packed, septets.len(), udh_len);
            prop_assert_eq!(unpacked, septets);
        }

        #[test]
        fn prop_gsm0338_strict_roundtrip(
            indices in proptest::collection::vec(0usize..137, 0..160)
        ) {
            const EXT_CHARS: [char; 10] = ['\x0C', '^', '{', '}', '\\', '[', '~', ']', '|', '€'];
            let mut s = String::new();
            for idx in indices {
                if idx < 127 {
                    let b = if idx >= GSM7_ESC as usize { idx + 1 } else { idx };
                    s.push(GSM0338_BASIC[b]);
                } else {
                    s.push(EXT_CHARS[idx - 127]);
                }
            }
            let encoded = encode_gsm0338_unpacked(&s, false).unwrap();
            let decoded = decode_gsm0338_unpacked(&encoded);
            prop_assert_eq!(decoded, s);
        }
    }
}
