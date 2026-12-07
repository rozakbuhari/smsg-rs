//! SMPP `data_coding` validation, GSM message class helpers, and text encode/decode.

use crate::gsm0338::{
    NationalLanguageShift, decode_gsm0338_unpacked, decode_gsm0338_with_shift,
    encode_gsm0338_unpacked,
};
use crate::split::ESM_CLASS_UDHI;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// Errors produced by SMS character encoding or `data_coding` validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SmsEncodingError {
    #[error("invalid SMPP data_coding value: {0}")]
    InvalidDataCoding(u8),
    #[error("character '{0}' (U+{1:04X}) cannot be encoded in target alphabet")]
    UnencodableChar(char, u32),
}

/// Validated SMPP `data_coding` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct DataCoding(u8);

impl DataCoding {
    pub const DEFAULT_GSM7: Self = Self(0);
    pub const IA5_ASCII: Self = Self(1);
    pub const OCTET_UNSPECIFIED_1: Self = Self(2);
    pub const LATIN1: Self = Self(3);
    pub const OCTET_UNSPECIFIED_2: Self = Self(4);
    pub const JIS: Self = Self(5);
    pub const CYRILLIC: Self = Self(6);
    pub const LATIN_HEBREW: Self = Self(7);
    pub const UCS2: Self = Self(8);
    pub const PICTOGRAM: Self = Self(9);
    pub const ISO_2022_JP: Self = Self(10);
    pub const EXTENDED_KANJI_JIS: Self = Self(13);
    pub const KS_C_5601: Self = Self(14);
    /// GSM-7 Class 0 (Flash SMS) under 3GPP TS 23.038 General Data Coding.
    pub const FLASH_GSM7: Self = Self(0x10);
    /// 8-bit binary Class 0 (Flash binary SMS) under 3GPP TS 23.038 General Data Coding.
    pub const FLASH_8BIT: Self = Self(0x14);
    /// UCS-2 Class 0 (Flash SMS) under 3GPP TS 23.038 General Data Coding.
    pub const FLASH_UCS2: Self = Self(0x18);
    /// GSM-7 Class 0 (Flash SMS) under 3GPP TS 23.038 `0xF0` data coding / message class mask.
    pub const FLASH_GSM7_F0: Self = Self(0xF0);
    /// 8-bit binary Class 0 under 3GPP TS 23.038 `0xF0` data coding / message class mask.
    pub const BINARY_CLASS0: Self = Self(0xF4);
    /// 8-bit binary Class 1 (ME-specific, standard WAP Push SI/SL) under 3GPP TS 23.038.
    pub const WAP_PUSH_8BIT: Self = Self(0xF5);

    /// Validate an outbound SMPP `data_coding` value.
    ///
    /// Allowed values:
    /// - Standard SMPP data codings: `{0..=10, 13, 14}`
    /// - 3GPP TS 23.038 General Data Coding with message class: `0x10..=0x1B`
    ///   (includes Flash Class 0 `0x10` GSM-7, `0x14` 8-bit, `0x18` UCS-2)
    /// - 3GPP TS 23.038 data coding / message class: `0xF0..=0xF7`
    ///   (includes Flash GSM-7 `0xF0`, WAP Push 8-bit `0xF5`, SIM data download `0xF6`)
    ///
    /// Reserved values (`11`, `12`, `15`, `0x1C..=0xEF`, `0xF8..=0xFF`) are rejected.
    #[inline]
    pub const fn new(value: u8) -> Result<Self, SmsEncodingError> {
        match value {
            0..=10 | 13 | 14 | 0x10..=0x1B | 0xF0..=0xF7 => Ok(Self(value)),
            _ => Err(SmsEncodingError::InvalidDataCoding(value)),
        }
    }

    /// Return the underlying SMPP `data_coding` byte.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for DataCoding {
    type Error = SmsEncodingError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<DataCoding> for u8 {
    #[inline]
    fn from(dc: DataCoding) -> Self {
        dc.0
    }
}

/// Validate an outbound SMPP `data_coding` byte (standard SMPP, 3GPP Flash/Class `0x10..=0x1B`,
/// and `0xF0..=0xF7` message-class / WAP Push codings).
#[inline]
pub const fn validate_data_coding(data_coding: u8) -> Result<DataCoding, SmsEncodingError> {
    DataCoding::new(data_coding)
}

/// Returns `true` if `data_coding` uses the 3GPP TS 23.038 `0xF0` data coding /
/// message class mask (bits 7..4 == `1111`).
#[inline]
pub const fn is_gsm_message_class(data_coding: u8) -> bool {
    (data_coding & 0xF0) == 0xF0
}

/// Extract the GSM message class (`0..=3`) when `data_coding` carries explicit class bits
/// (`0xF0..=0xFF` or 3GPP TS 23.038 General Data Coding `0x10..=0x1B`).
#[inline]
pub const fn gsm_message_class(data_coding: u8) -> Option<u8> {
    if is_gsm_message_class(data_coding) || matches!(data_coding, 0x10..=0x1B) {
        Some(data_coding & 0x03)
    } else {
        None
    }
}

/// Returns `true` if `data_coding` indicates a Class 0 Flash SMS
/// (`0x10` GSM-7 Class 0, `0x14` 8-bit Class 0, `0x18` UCS-2 Class 0, `0xF0` GSM-7 Class 0,
/// or `0xF4` 8-bit Class 0).
#[inline]
pub const fn is_flash_coding(data_coding: u8) -> bool {
    matches!(data_coding, 0x10 | 0x14 | 0x18 | 0xF0 | 0xF4)
}

/// Returns `true` if `data_coding` indicates an 8-bit binary / WAP Push / SIM data payload
/// (`0x02`, `0x04`, `0x14..=0x17`, `0xF4..=0xF7`).
#[inline]
pub const fn is_binary_coding(data_coding: u8) -> bool {
    matches!(data_coding, 0x02 | 0x04 | 0x14..=0x17 | 0xF4..=0xF7)
}

/// Returns `true` if `data_coding` indicates GSM Class 2 SIM/USIM data download
/// (`0xF2`, `0xF6`, or 8-bit binary Class 2 `0x16`), excluding Class 2 text codings
/// (`0x12` GSM-7, `0x1A` UCS-2) so multipart text MOs are still reassembled.
#[inline]
pub const fn is_sim_data_download(data_coding: u8) -> bool {
    (is_gsm_message_class(data_coding) && (data_coding & 0x03) == 2) || data_coding == 0x16
}

/// Normalize an inbound or message-class `data_coding` byte to its underlying base alphabet:
/// - `0x10..=0x13` -> `0` (GSM 7-bit)
/// - `0x14..=0x17` -> `4` (8-bit binary)
/// - `0x18..=0x1B` -> `8` (UCS-2 / UTF-16BE)
/// - `0xF0..=0xFF` -> `0` (GSM 7-bit, bit 2 clear) or `4` (8-bit binary, bit 2 set)
#[inline]
pub const fn normalize_inbound_data_coding(data_coding: u8) -> u8 {
    match data_coding {
        0x10..=0x13 => 0,
        0x14..=0x17 => 4,
        0x18..=0x1B => 8,
        dc if is_gsm_message_class(dc) => {
            if (dc & 0x04) != 0 {
                4
            } else {
                0
            }
        }
        _ => data_coding,
    }
}

/// Encode UTF-8 text using an `encoding_rs` encoding, replacing any unmappable characters
/// cleanly with ASCII `'?'` instead of WHATWG HTML numeric character references (`&#NNNN;`).
fn encode_with_question_mark_replacement(
    encoding: &'static encoding_rs::Encoding,
    text: &str,
) -> Vec<u8> {
    let mut encoder = encoding.new_encoder();
    let mut out = Vec::with_capacity(text.len() + 16);
    let mut scratch = [0u8; 256];
    let mut src = text;
    loop {
        let (result, read, written) =
            encoder.encode_from_utf8_without_replacement(src, &mut scratch, true);
        out.extend_from_slice(&scratch[..written]);
        src = &src[read..];
        match result {
            encoding_rs::EncoderResult::InputEmpty => break,
            encoding_rs::EncoderResult::OutputFull => continue,
            encoding_rs::EncoderResult::Unmappable(_) => {
                // Feed '?' through the encoder so stateful encodings (ISO-2022-JP)
                // emit the proper shift back to ASCII before '?'.
                let mut q_src = "?";
                while !q_src.is_empty() {
                    let (q_res, q_read, q_written) = encoder.encode_from_utf8_without_replacement(
                        q_src,
                        &mut scratch,
                        src.is_empty(),
                    );
                    out.extend_from_slice(&scratch[..q_written]);
                    q_src = &q_src[q_read..];
                    if matches!(q_res, encoding_rs::EncoderResult::InputEmpty) {
                        break;
                    }
                    if matches!(q_res, encoding_rs::EncoderResult::Unmappable(_)) {
                        out.push(b'?');
                        break;
                    }
                }
            }
        }
    }
    out
}

/// Encode UTF-8 text into SMPP `short_message` bytes according to `data_coding`.
///
/// Supported `data_coding` values include standard SMPP `{0..=10, 13, 14}`,
/// 3GPP General Data Coding `0x10..=0x1B` (including Flash SMS `0x10` GSM-7 and `0x18` UCS-2),
/// and `0xF0..=0xF7` (including Flash GSM-7 `0xF0` and WAP Push 8-bit `0xF5`).
/// Reserved values return `Err(SmsEncodingError::InvalidDataCoding)`.
pub fn encode_text(text: &str, data_coding: u8) -> Result<Bytes, SmsEncodingError> {
    let validated = validate_data_coding(data_coding)?.as_u8();
    let dc = normalize_inbound_data_coding(validated);
    let out = match dc {
        0 => encode_gsm0338_unpacked(text, true)?,
        1 => text
            .chars()
            .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
            .collect(),
        2 | 4 => return Ok(Bytes::copy_from_slice(text.as_bytes())),
        // True ISO-8859-1 (Latin-1): U+0000..=U+00FF map 1:1 to 0x00..=0xFF; others -> '?' (NOT Windows-1252).
        3 => text
            .chars()
            .map(|c| {
                let cp = c as u32;
                if cp <= 0xFF { cp as u8 } else { b'?' }
            })
            .collect(),
        5 | 9 => encode_with_question_mark_replacement(encoding_rs::SHIFT_JIS, text),
        6 => encode_with_question_mark_replacement(encoding_rs::ISO_8859_5, text),
        7 => encode_with_question_mark_replacement(encoding_rs::ISO_8859_8, text),
        8 => {
            let mut buf = Vec::with_capacity(text.len() * 2);
            for unit in text.encode_utf16() {
                buf.extend_from_slice(&unit.to_be_bytes());
            }
            buf
        }
        10 => encode_with_question_mark_replacement(encoding_rs::ISO_2022_JP, text),
        // Extended Kanji JIS (JIS X 0212 / EUC-JP) instead of raw UTF-8.
        13 => encode_with_question_mark_replacement(encoding_rs::EUC_JP, text),
        14 => encode_with_question_mark_replacement(encoding_rs::EUC_KR, text),
        _ => return Err(SmsEncodingError::InvalidDataCoding(data_coding)),
    };
    Ok(Bytes::from(out))
}

/// Lossily decode SMPP `short_message` bytes into a UTF-8 `String`.
///
/// Handles inbound `0xF0`-masked GSM message class values as well as all standard
/// SMPP `data_coding` values without panicking on invalid byte sequences.
pub fn decode_text(bytes: &[u8], data_coding: u8) -> String {
    decode_text_with_shift(bytes, data_coding, NationalLanguageShift::DEFAULT)
}

/// Lossily decode SMPP `short_message` bytes into a UTF-8 `String`, applying the given
/// 3GPP TS 23.038 National Language Shift tables when `data_coding` normalizes to GSM-7 (`0`).
pub fn decode_text_with_shift(
    bytes: &[u8],
    data_coding: u8,
    shift: NationalLanguageShift,
) -> String {
    match normalize_inbound_data_coding(data_coding) {
        0 => {
            if shift.is_default() {
                decode_gsm0338_unpacked(bytes)
            } else {
                decode_gsm0338_with_shift(bytes, shift)
            }
        }
        1 => bytes
            .iter()
            .map(|&b| {
                if b.is_ascii() {
                    b as char
                } else {
                    char::REPLACEMENT_CHARACTER
                }
            })
            .collect(),
        // True ISO-8859-1 (Latin-1): 0x00..=0xFF map 1:1 to U+0000..=U+00FF (NOT Windows-1252).
        3 => bytes.iter().map(|&b| b as char).collect(),
        5 | 9 => encoding_rs::SHIFT_JIS.decode(bytes).0.into_owned(),
        6 => encoding_rs::ISO_8859_5.decode(bytes).0.into_owned(),
        7 => encoding_rs::ISO_8859_8.decode(bytes).0.into_owned(),
        8 => decode_utf16be_lossy(bytes),
        10 => encoding_rs::ISO_2022_JP.decode(bytes).0.into_owned(),
        13 => encoding_rs::EUC_JP.decode(bytes).0.into_owned(),
        14 => encoding_rs::EUC_KR.decode(bytes).0.into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Decode an SMPP `short_message` that may carry a UDH (`esm_class & 0x40 != 0`),
/// automatically stripping the UDH and applying any National Language Shift IEIs (`0x24`/`0x25`).
pub fn decode_text_with_udh(bytes: &[u8], data_coding: u8, esm_class: u8) -> String {
    if (esm_class & ESM_CLASS_UDHI) != 0 && !bytes.is_empty() {
        let udhl = bytes[0] as usize;
        if let Some(udh_end) = 1usize.checked_add(udhl)
            && udh_end <= bytes.len()
        {
            let shift = NationalLanguageShift::from_udh(bytes);
            return decode_text_with_shift(&bytes[udh_end..], data_coding, shift);
        }
    }
    decode_text(bytes, data_coding)
}

fn decode_utf16be_lossy(bytes: &[u8]) -> String {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    let iter = chunks.iter().map(|&pair| u16::from_be_bytes(pair));
    let mut out = String::with_capacity(chunks.len());
    for decoded in char::decode_utf16(iter) {
        out.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    if !remainder.is_empty() {
        out.push(char::REPLACEMENT_CHARACTER);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_coding_validation_accepts_and_rejects() {
        for dc in [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14, 0x10, 0x14, 0x18, 0xF0, 0xF4, 0xF5, 0xF6,
        ] {
            assert_eq!(validate_data_coding(dc).unwrap().as_u8(), dc);
        }
        for bad in [11, 12, 15, 0x1C, 0x20, 0xF8, 0xFF] {
            assert_eq!(
                validate_data_coding(bad),
                Err(SmsEncodingError::InvalidDataCoding(bad))
            );
        }
    }

    #[test]
    fn flash_and_binary_coding_helpers() {
        for dc in [0x10, 0x14, 0x18, 0xF0, 0xF4] {
            assert!(is_flash_coding(dc), "expected 0x{dc:02X} to be flash");
            assert_eq!(gsm_message_class(dc), Some(0));
        }
        for dc in [0x00, 0x04, 0x08, 0x11, 0x19, 0xF1, 0xF5] {
            assert!(!is_flash_coding(dc), "expected 0x{dc:02X} not to be flash");
        }
        for dc in [0x02, 0x04, 0x14, 0x15, 0xF4, 0xF5, 0xF6] {
            assert!(is_binary_coding(dc), "expected 0x{dc:02X} to be binary");
        }
        for dc in [0x00, 0x01, 0x03, 0x08, 0x10, 0x18, 0xF0] {
            assert!(
                !is_binary_coding(dc),
                "expected 0x{dc:02X} not to be binary"
            );
        }

        // Flash GSM-7 (0x10, 0xF0) and Flash UCS-2 (0x18) encode/decode round-trip
        let f10 = encode_text("FLASH €10", 0x10).unwrap();
        assert_eq!(decode_text(&f10, 0x10), "FLASH €10");
        assert_eq!(f10, encode_text("FLASH €10", 0x00).unwrap());

        let ff0 = encode_text("FLASH €10", 0xF0).unwrap();
        assert_eq!(decode_text(&ff0, 0xF0), "FLASH €10");
        assert_eq!(ff0, f10);

        let f18 = encode_text("Flash 🚨 警告", 0x18).unwrap();
        assert_eq!(decode_text(&f18, 0x18), "Flash 🚨 警告");
        assert_eq!(f18, encode_text("Flash 🚨 警告", 0x08).unwrap());
    }

    #[test]
    fn gsm_message_class_helpers() {
        assert!(is_gsm_message_class(0xF0));
        assert_eq!(gsm_message_class(0xF0), Some(0)); // Flash GSM-7
        assert_eq!(normalize_inbound_data_coding(0xF0), 0);
        assert_eq!(gsm_message_class(0xF6), Some(2)); // Class 2 8-bit SIM
        assert!(is_sim_data_download(0xF6));
        assert!(is_sim_data_download(0xF2));
        assert!(!is_sim_data_download(0xF0));
        assert_eq!(normalize_inbound_data_coding(0xF4), 4);
        assert_eq!(normalize_inbound_data_coding(8), 8);
    }

    #[test]
    fn encode_decode_roundtrips() {
        // GSM-7
        let b = encode_text("Hello €100 @home", 0).unwrap();
        assert_eq!(decode_text(&b, 0), "Hello €100 @home");
        // Inbound flash GSM-7 (0xF0)
        assert_eq!(decode_text(&b, 0xF0), "Hello €100 @home");

        // ASCII
        let b = encode_text("Hello 123", 1).unwrap();
        assert_eq!(decode_text(&b, 1), "Hello 123");

        // ISO-8859-1
        let b = encode_text("café", 3).unwrap();
        assert_eq!(decode_text(&b, 3), "café");

        // Shift_JIS (5 & 9)
        let b5 = encode_text("こんにちは", 5).unwrap();
        assert_eq!(decode_text(&b5, 5), "こんにちは");
        let b9 = encode_text("テスト", 9).unwrap();
        assert_eq!(decode_text(&b9, 9), "テスト");

        // ISO-8859-5 (Cyrillic)
        let b6 = encode_text("Привет", 6).unwrap();
        assert_eq!(decode_text(&b6, 6), "Привет");

        // ISO-8859-8 (Hebrew)
        let b7 = encode_text("שלום", 7).unwrap();
        assert_eq!(decode_text(&b7, 7), "שלום");

        // UTF-16BE (UCS-2) including surrogate pair emoji
        let b8 = encode_text("Hi 👋 世界", 8).unwrap();
        assert_eq!(decode_text(&b8, 8), "Hi 👋 世界");

        // ISO-2022-JP
        let b10 = encode_text("日本語", 10).unwrap();
        assert_eq!(decode_text(&b10, 10), "日本語");

        // EUC-KR
        let b14 = encode_text("안녕하세요", 14).unwrap();
        assert_eq!(decode_text(&b14, 14), "안녕하세요");

        // Extended Kanji JIS (13 -> EUC-JP)
        let b13 = encode_text("日本語", 13).unwrap();
        assert_eq!(decode_text(&b13, 13), "日本語");
        assert_ne!(b13.as_ref(), "日本語".as_bytes());

        // Raw 8-bit octets (2, 4)
        for dc in [2, 4] {
            let b = encode_text("raw-bytes-🚀", dc).unwrap();
            assert_eq!(decode_text(&b, dc), "raw-bytes-🚀");
        }
    }

    #[test]
    fn decode_utf16be_odd_and_unpaired_surrogate_is_lossy_safe() {
        let s = decode_text(&[0x00, 0x41, 0xD8, 0x3D, 0x42], 8);
        assert_eq!(s, "A\u{FFFD}\u{FFFD}");
    }

    #[test]
    fn no_html_entities_true_iso_8859_1_dc13_and_sim_class2_text() {
        // Unmappable emoji must become '?', NEVER HTML numeric entity "&#128512;".
        for dc in [3, 5, 6, 7, 9, 10, 13, 14] {
            let encoded = encode_text("Hi😀ok", dc).unwrap();
            let decoded = decode_text(&encoded, dc);
            assert!(
                !decoded.contains("&#"),
                "dc={dc} emitted HTML entity: {decoded:?}"
            );
            assert_eq!(decoded, "Hi?ok", "dc={dc} mismatch");
        }

        // True ISO-8859-1 (dc=3): '€' is NOT 0x80 (Windows-1252); byte 0x80 decodes as U+0080.
        let latin1_euro = encode_text("10€", 3).unwrap();
        assert_eq!(latin1_euro.as_ref(), b"10?");
        assert_eq!(decode_text(&[0x80, 0xE9], 3), "\u{0080}é");

        // ISO-2022-JP stateful shift back to ASCII before '?' replacement.
        let jp_emoji = encode_text("日本語😀ABC", 10).unwrap();
        assert_eq!(decode_text(&jp_emoji, 10), "日本語?ABC");

        // is_sim_data_download excludes Class 2 text codings (0x12 GSM-7, 0x1A UCS-2).
        assert!(is_sim_data_download(0xF6));
        assert!(is_sim_data_download(0xF2));
        assert!(is_sim_data_download(0x16));
        assert!(!is_sim_data_download(0x12));
        assert!(!is_sim_data_download(0x1A));
    }
}
