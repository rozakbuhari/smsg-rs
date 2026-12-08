/* tslint:disable */
/* eslint-disable */

/**
 * Tool 1: Analyze SMS text using real `smsg-sms` GSM-7 / NLI / UCS-2 encoding and splitting.
 */
export function analyze_sms_json(text: string, options_json: string): string;

/**
 * Tool 2: Decode one or more concatenated SMPP v3.4 / v5.0 PDU hex frames with exact byte
 * offsets, TLV decoding, `short_message` charset decoding, and automatic DLR receipt parsing.
 */
export function decode_smpp_hex_json(hex_input: string): string;

/**
 * Tool 1: Inspect an SMPP source/destination address using real `smsg-core` TON/NPI detection
 * and 3GPP / SMPP v3.4 validation rules.
 */
export function inspect_address_json(address: string): string;

/**
 * Tool 2: Standalone SMPP Delivery Receipt (DLR) text parser and hex/decimal ID normalizer.
 */
export function parse_dlr_text_json(dlr_text: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly analyze_sms_json: (a: number, b: number, c: number, d: number) => [number, number];
    readonly decode_smpp_hex_json: (a: number, b: number) => [number, number];
    readonly inspect_address_json: (a: number, b: number) => [number, number];
    readonly parse_dlr_text_json: (a: number, b: number) => [number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
