//! Workspace-internal WebAssembly bindings exposing `smsg-core`, `smsg-sms`, and `smsg-smpp`
//! to browser-based telecom developer tools.
//!
//! All analysis and decoding logic lives in pure Rust modules ([`sms_inspector`] and
//! [`smpp_decoder`]) so native `cargo test -p smsg-wasm` exercises the exact same code paths
//! shipped in the `.wasm` bundle.

pub mod smpp_decoder;
pub mod sms_inspector;

use wasm_bindgen::prelude::wasm_bindgen;

/// Tool 1: Analyze SMS text using real `smsg-sms` GSM-7 / NLI / UCS-2 encoding and splitting.
#[wasm_bindgen]
pub fn analyze_sms_json(text: &str, options_json: &str) -> String {
    sms_inspector::analyze_sms_json(text, options_json)
}

/// Tool 1: Inspect an SMPP source/destination address using real `smsg-core` TON/NPI detection
/// and 3GPP / SMPP v3.4 validation rules.
#[wasm_bindgen]
pub fn inspect_address_json(address: &str) -> String {
    sms_inspector::inspect_address_json(address)
}

/// Tool 2: Decode one or more concatenated SMPP v3.4 / v5.0 PDU hex frames with exact byte
/// offsets, TLV decoding, `short_message` charset decoding, and automatic DLR receipt parsing.
#[wasm_bindgen]
pub fn decode_smpp_hex_json(hex_input: &str) -> String {
    smpp_decoder::decode_smpp_hex_json(hex_input)
}

/// Tool 2: Standalone SMPP Delivery Receipt (DLR) text parser and hex/decimal ID normalizer.
#[wasm_bindgen]
pub fn parse_dlr_text_json(dlr_text: &str) -> String {
    smpp_decoder::parse_dlr_text_json(dlr_text)
}
