/**
 * Shared lazy loader for the compiled Rust `smsg-wasm` bundle (`/wasm/smsg_wasm.js`).
 *
 * Uses a runtime dynamic import with `@vite-ignore` so Vite/Astro does not try to bundle
 * static assets from `public/wasm/`, and caches a singleton initialization Promise so the
 * WebAssembly module is fetched and instantiated at most once per page load.
 */

export interface AnalyzeSmsOptions {
  force_encoding?: 'auto' | 'gsm7' | 'ucs2';
  split_method?: 'udh8' | 'udh16' | 'sar' | 'payload';
  nli_table?: 'none' | 'auto' | 'turkish' | 'spanish' | 'portuguese';
  cost_per_segment?: number;
  monthly_volume?: number;
}

export interface SarTlvsHex {
  sar_msg_ref_num: string;
  sar_total_segments: string;
  sar_segment_seqnum: string;
}

export interface SegmentInfo {
  index: number;
  text: string;
  units: number;
  udh_hex: string;
  payload_hex: string;
  wire_hex: string;
  total_bytes: number;
  sar_tlvs_hex?: SarTlvsHex;
}

export interface CostBombInfo {
  char_index: number;
  byte_offset: number;
  character: string;
  codepoint: string;
  unicode_name_hint: string;
  gsm7_suggestion: string | null;
}

export interface ExtendedGsm7Info {
  char_index: number;
  byte_offset: number;
  character: string;
  codepoint: string;
  septets: number;
  escape_hex: string;
}

export interface SanitizedPreview {
  text: string;
  encoding: string;
  segment_count: number;
  saved_segments: number;
  replacements_count: number;
  fully_gsm7: boolean;
}

export interface NliComparison {
  recommended_table: string;
  locking: string;
  single: string;
  nli_segment_count: number;
  ucs2_segment_count: number;
  saved_segments: number;
  udh_hex: string;
}

export interface CostEstimate {
  cost_per_segment: number;
  monthly_volume: number;
  per_message_cost: number;
  monthly_cost: number;
  sanitized_monthly_cost: number;
  monthly_savings: number;
}

export interface AnalyzeSmsResult {
  encoding: string;
  data_coding: number;
  data_coding_hex: string;
  char_count: number;
  unit_count: number;
  unit_label: string;
  single_limit: number;
  multipart_limit: number;
  segment_count: number;
  pdu_count: number;
  remaining_in_segment: number;
  split_method: string;
  nli_locking: string;
  nli_single: string;
  segments: SegmentInfo[];
  cost_bombs: CostBombInfo[];
  extended_gsm7_chars: ExtendedGsm7Info[];
  sanitized: SanitizedPreview;
  nli_comparison: NliComparison | null;
  cost_estimate: CostEstimate | null;
}

export interface AddressInspection {
  address: string;
  wire_address: string;
  ton: number;
  ton_name: string;
  npi: number;
  npi_name: string;
  address_type: string;
  valid: boolean;
  valid_as_source: boolean;
  valid_as_dest: boolean;
  octet_length: number;
  septet_length: number | null;
  warnings: string[];
}

export interface FieldJson {
  section: string;
  name: string;
  value: string;
  display: string;
  offset_start: number;
  offset_end: number;
  description: string;
}

export interface TlvJson {
  tag: number;
  tag_hex: string;
  tag_name: string;
  length: number;
  value_hex: string;
  decoded: string;
  offset_start: number;
  offset_end: number;
}

export interface MultipartInfoJson {
  ref_num: number;
  total: number;
  seq: number;
}

export interface ShortMessageDecodedJson {
  source: string;
  data_coding: number;
  data_coding_hex: string;
  data_coding_name: string;
  has_udh: boolean;
  udh_hex: string;
  nli_locking: string;
  nli_single: string;
  multipart: MultipartInfoJson | null;
  text: string;
  byte_length: number;
}

export interface DlrJson {
  id: string;
  id_from_tlv: boolean;
  id_as_dec: string | null;
  id_as_hex: string | null;
  sub: string;
  dlvrd: string;
  submit_date: string;
  done_date: string;
  stat: string;
  err: string;
  text: string;
  is_terminal: boolean;
  message_state: number;
}

export interface DecodedPduJson {
  pdu_index: number;
  byte_offset: number;
  byte_length: number;
  raw_hex: string[];
  command_id: number | null;
  command_id_hex: string | null;
  command_name: string;
  command_status: number | null;
  command_status_hex: string | null;
  status_name: string;
  status_description: string;
  sequence_number: number | null;
  parse_error: string | null;
  fields: FieldJson[];
  tlvs: TlvJson[];
  short_message_decoded: ShortMessageDecodedJson | null;
  dlr: DlrJson | null;
}

export interface DecodeSmppHexResult {
  total_bytes: number;
  pdu_count: number;
  pdus: DecodedPduJson[];
  input_error: string | null;
}

export interface IdConversionJson {
  input: string;
  as_decimal: string | null;
  as_hex: string | null;
}

export interface StandaloneDlrResult {
  valid: boolean;
  dlr: DlrJson | null;
  id_conversion: IdConversionJson | null;
  error: string | null;
}

export interface SmsgWasmModule {
  default: (module_or_path?: { module_or_path: string | URL | Request | Response | BufferSource | WebAssembly.Module }) => Promise<unknown>;
  analyze_sms_json: (text: string, options_json: string) => string;
  inspect_address_json: (address: string) => string;
  decode_smpp_hex_json: (hex_input: string) => string;
  parse_dlr_text_json: (dlr_text: string) => string;
}

const WASM_JS_PATH = '/wasm/smsg_wasm.js';
const WASM_BG_PATH = '/wasm/smsg_wasm_bg.wasm';

let wasmModulePromise: Promise<SmsgWasmModule> | null = null;
let wasmModuleInstance: SmsgWasmModule | null = null;

/**
 * Loads and initializes the `smsg-wasm` WebAssembly module once.
 */
export function loadSmsgWasm(): Promise<SmsgWasmModule> {
  if (wasmModuleInstance) {
    return Promise.resolve(wasmModuleInstance);
  }
  if (!wasmModulePromise) {
    wasmModulePromise = (async () => {
      const mod = (await import(/* @vite-ignore */ WASM_JS_PATH)) as SmsgWasmModule;
      await mod.default({ module_or_path: WASM_BG_PATH });
      wasmModuleInstance = mod;
      return mod;
    })().catch((err) => {
      wasmModulePromise = null;
      throw err;
    });
  }
  return wasmModulePromise;
}

/**
 * Returns true if `smsg-wasm` has already finished initializing in this page session.
 */
export function isSmsgWasmReady(): boolean {
  return wasmModuleInstance !== null;
}

/**
 * Tool 1: Analyze SMS encoding, segments, cost bombs, NLI savings, and monthly spend.
 */
export async function analyzeSms(
  text: string,
  options: AnalyzeSmsOptions = {},
): Promise<AnalyzeSmsResult> {
  const mod = await loadSmsgWasm();
  const raw = mod.analyze_sms_json(text, JSON.stringify(options));
  return JSON.parse(raw) as AnalyzeSmsResult;
}

/**
 * Tool 1: Inspect an SMPP source/destination address via `smsg-core::connector::detect_ton_npi`.
 */
export async function inspectAddress(address: string): Promise<AddressInspection> {
  const mod = await loadSmsgWasm();
  const raw = mod.inspect_address_json(address);
  return JSON.parse(raw) as AddressInspection;
}

/**
 * Tool 2: Decode one or more concatenated SMPP v3.4/v5.0 PDU hex frames (or Wireshark dumps).
 */
export async function decodeSmppHex(hexInput: string): Promise<DecodeSmppHexResult> {
  const mod = await loadSmsgWasm();
  const raw = mod.decode_smpp_hex_json(hexInput);
  return JSON.parse(raw) as DecodeSmppHexResult;
}

/**
 * Tool 2: Parse standalone SMPP Delivery Receipt text and convert hex/decimal SMSC message IDs.
 */
export async function parseDlrText(dlrText: string): Promise<StandaloneDlrResult> {
  const mod = await loadSmsgWasm();
  const raw = mod.parse_dlr_text_json(dlrText);
  return JSON.parse(raw) as StandaloneDlrResult;
}
