//! SMPP `data_coding` validation, GSM message class helpers, and text encode/decode.

use crate::gsm0338::{decode_gsm0338_unpacked, encode_gsm0338_unpacked};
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

    /// Validate an outbound SMPP `data_coding` value.
    ///
    /// Allowed values: `{0..=10, 13, 14}`. Values `11`, `12`, and `>= 15` are rejected.
    #[inline]
    pub const fn new(value: u8) -> Result<Self, SmsEncodingError> {
        match value {
            0..=10 | 13 | 14 => Ok(Self(value)),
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

/// Validate an outbound SMPP `data_coding` byte (`{0..=10, 13, 14}`).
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

/// Extract the GSM message class (`0..=3`) when `(data_coding & 0xF0) == 0xF0`.
#[inline]
pub const fn gsm_message_class(data_coding: u8) -> Option<u8> {
    if is_gsm_message_class(data_coding) {
        Some(data_coding & 0x03)
    } else {
        None
    }
}

/// Returns `true` if `data_coding` indicates GSM Class 2 (SIM/USIM data download).
#[inline]
pub const fn is_sim_data_download(data_coding: u8) -> bool {
    matches!(gsm_message_class(data_coding), Some(2))
}

/// Normalize an inbound `data_coding` byte by mapping `0xF0`-masked GSM message
/// class values to `0` (GSM 7-bit, bit 2 clear) or `4` (8-bit data, bit 2 set).
#[inline]
pub const fn normalize_inbound_data_coding(data_coding: u8) -> u8 {
    if is_gsm_message_class(data_coding) {
        if (data_coding & 0x04) != 0 { 4 } else { 0 }
    } else {
        data_coding
    }
}

/// Encode UTF-8 text into SMPP `short_message` bytes according to `data_coding`.
///
/// Supported `data_coding` values: `{0..=10, 13, 14}`.
/// `11`, `12`, and values `>= 15` return `Err(SmsEncodingError::InvalidDataCoding)`.
pub fn encode_text(text: &str, data_coding: u8) -> Result<Bytes, SmsEncodingError> {
    let dc = validate_data_coding(data_coding)?.as_u8();
    let out = match dc {
        0 => encode_gsm0338_unpacked(text, true)?,
        1 => text
            .chars()
            .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
            .collect(),
        2 | 4 | 13 => return Ok(Bytes::copy_from_slice(text.as_bytes())),
        3 => encoding_rs::WINDOWS_1252.encode(text).0.into_owned(),
        5 | 9 => encoding_rs::SHIFT_JIS.encode(text).0.into_owned(),
        6 => encoding_rs::ISO_8859_5.encode(text).0.into_owned(),
        7 => encoding_rs::ISO_8859_8.encode(text).0.into_owned(),
        8 => {
            let mut buf = Vec::with_capacity(text.len() * 2);
            for unit in text.encode_utf16() {
                buf.extend_from_slice(&unit.to_be_bytes());
            }
            buf
        }
        10 => encoding_rs::ISO_2022_JP.encode(text).0.into_owned(),
        14 => encoding_rs::EUC_KR.encode(text).0.into_owned(),
        _ => return Err(SmsEncodingError::InvalidDataCoding(data_coding)),
    };
    Ok(Bytes::from(out))
}

/// Lossily decode SMPP `short_message` bytes into a UTF-8 `String`.
///
/// Handles inbound `0xF0`-masked GSM message class values as well as all standard
/// SMPP `data_coding` values without panicking on invalid byte sequences.
pub fn decode_text(bytes: &[u8], data_coding: u8) -> String {
    match normalize_inbound_data_coding(data_coding) {
        0 => decode_gsm0338_unpacked(bytes),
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
        3 => encoding_rs::WINDOWS_1252.decode(bytes).0.into_owned(),
        5 | 9 => encoding_rs::SHIFT_JIS.decode(bytes).0.into_owned(),
        6 => encoding_rs::ISO_8859_5.decode(bytes).0.into_owned(),
        7 => encoding_rs::ISO_8859_8.decode(bytes).0.into_owned(),
        8 => decode_utf16be_lossy(bytes),
        10 => encoding_rs::ISO_2022_JP.decode(bytes).0.into_owned(),
        14 => encoding_rs::EUC_KR.decode(bytes).0.into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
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
        for dc in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14] {
            assert_eq!(validate_data_coding(dc).unwrap().as_u8(), dc);
        }
        for bad in [11, 12, 15, 16, 0xF0, 0xFF] {
            assert_eq!(
                validate_data_coding(bad),
                Err(SmsEncodingError::InvalidDataCoding(bad))
            );
        }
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

        // Raw UTF-8 (2, 4, 13)
        for dc in [2, 4, 13] {
            let b = encode_text("raw-bytes-🚀", dc).unwrap();
            assert_eq!(decode_text(&b, dc), "raw-bytes-🚀");
        }
    }

    #[test]
    fn decode_utf16be_odd_and_unpaired_surrogate_is_lossy_safe() {
        let s = decode_text(&[0x00, 0x41, 0xD8, 0x3D, 0x42], 8);
        assert_eq!(s, "A\u{FFFD}\u{FFFD}");
    }
}
