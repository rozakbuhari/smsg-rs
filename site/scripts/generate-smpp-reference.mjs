#!/usr/bin/env node
/**
 * Zero-dependency SMPP v3.4/v5.0 Reference Generator for smsg-rs Starlight docs.
 *
 * Parses Rust source directly so the published reference never drifts from code:
 *   - crates/smsg-smpp/src/status.rs    (CommandStatus ESME_* constants & is_retryable)
 *   - crates/smsg-engine/src/egress.rs  (submit_error_retrial_policy retry counts & delays)
 *   - crates/smsg-smpp/src/tlv.rs       (tlv_tag::* constants & typed TLV helpers)
 *
 * Generates:
 *   - site/src/content/docs/reference/smpp-status-codes.md
 *   - site/src/content/docs/reference/smpp-tlvs.md
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const SITE_DIR = resolve(__dirname, '..');
const REPO_ROOT = resolve(SITE_DIR, '..');

const STATUS_RS = resolve(REPO_ROOT, 'crates/smsg-smpp/src/status.rs');
const TLV_RS = resolve(REPO_ROOT, 'crates/smsg-smpp/src/tlv.rs');
const EGRESS_RS = resolve(REPO_ROOT, 'crates/smsg-engine/src/egress.rs');
const OUT_DIR = resolve(SITE_DIR, 'src/content/docs/reference');

// ---------------------------------------------------------------------------
// 1. Metadata maps (protocol meaning, troubleshooting, TLV categories/usage)
// ---------------------------------------------------------------------------

const STATUS_META = {
  ESME_ROK: {
    meaning: 'No error; command succeeded.',
    note: 'Normal success response on bind, submit_sm, deliver_sm, enquire_link, and unbind.',
  },
  ESME_RINVMSGLEN: {
    meaning: 'Message length is invalid (`sm_length` out of range or mismatched).',
    note: 'Check `short_message` vs `message_payload` (`0x0424`) usage and `long_content_max_parts`.',
  },
  ESME_RINVCMDLEN: {
    meaning: 'Command length in SMPP header is invalid (< 16 or exceeds max PDU size).',
    note: 'Usually indicates TCP framing corruption or an oversized payload without `message_payload`.',
  },
  ESME_RINVCMDID: {
    meaning: 'Command ID is unknown or unsupported by peer.',
    note: 'Check whether the carrier supports `data_sm` (`dlr_pdu_mode`) or v5.0 operations.',
  },
  ESME_RINVBNDSTS: {
    meaning: 'Incorrect bind status for the given command (e.g. `submit_sm` on a receiver bind).',
    note: 'Verify connector `bind_mode` (`transceiver`, `transmitter`, `receiver`).',
  },
  ESME_RALYBND: {
    meaning: 'ESME already in bound state (carrier bind limit reached).',
    note: 'In cluster mode, `smsg-rs` prevents this via fenced KV slot leases; check for duplicate external binds using the same `system_id`.',
  },
  ESME_RINVPRTFLG: {
    meaning: 'Invalid `priority_flag` value (valid SMPP range is `0`–`3`).',
    note: 'Verify request `priority` or connector default `priority_flag`.',
  },
  ESME_RINVREGDLVFLG: {
    meaning: 'Invalid `registered_delivery` flag.',
    note: 'Some carriers reject intermediate receipt bits; try `dlr-level=1` or `2`.',
  },
  ESME_RSYSERR: {
    meaning: 'SMSC internal system error.',
    note: 'Transient carrier fault; `smsg-rs` retries automatically and refunds if retries exhaust.',
  },
  ESME_RINVSRCADR: {
    meaning: 'Invalid source address (Sender ID rejected, too long, or wrong TON/NPI).',
    note: 'Check alphanumeric 11-septet limit, sender registration, or enable `auto_detect_ton_npi` / check `source_addr_ton` & `source_addr_npi`.',
  },
  ESME_RINVDSTADR: {
    meaning: 'Invalid destination address (malformed MSISDN, unroutable prefix, or leading `+` rejected).',
    note: '`smsg-rs` strips leading `+` for `TON=1`; verify `dest_addr_ton`/`dest_addr_npi` and MSISDN formatting.',
  },
  ESME_RINVMSGID: {
    meaning: 'Message ID is invalid (e.g. unknown ID on `query_sm`/`cancel_sm`/`replace_sm`).',
    note: 'Check `dlr_msgid_base` (hex vs decimal normalization) if correlating carrier IDs.',
  },
  ESME_RBINDFAIL: {
    meaning: 'Bind failed (generic authentication, IP allowlist, or account state failure).',
    note: 'Verify carrier IP whitelisting (static EIP/NAT GW), credentials, and `interface_version` (`0x34` vs `0x50`).',
  },
  ESME_RINVPASWD: {
    meaning: 'Invalid password on bind.',
    note: 'Verify connector `password` (or ESME user password on the SMPP server).',
  },
  ESME_RINVSYSID: {
    meaning: 'Invalid `system_id` on bind.',
    note: 'Verify connector `username` matches the carrier-assigned `system_id` (case-sensitive).',
  },
  ESME_RCANCELFAIL: {
    meaning: '`cancel_sm` request failed on the SMSC.',
    note: 'Message may already be delivered, expired, or unsupported by carrier.',
  },
  ESME_RREPLACEFAIL: {
    meaning: '`replace_sm` request failed on the SMSC.',
    note: 'Message may already be delivered or `replace_if_present_flag` unsupported.',
  },
  ESME_RMSGQFUL: {
    meaning: 'SMSC message queue is full.',
    note: 'Transient congestion; `smsg-rs` backs off and retries automatically. Lower `submit_throughput` or `max_window` if sustained.',
  },
  ESME_RINVSERTYP: {
    meaning: 'Invalid `service_type` field.',
    note: 'Most carriers expect empty `""` or a specific value like `"CMT"` / `"USSD"`.',
  },
  ESME_RINVNUMDESTS: {
    meaning: 'Invalid `number_of_dests` in `submit_multi`.',
    note: 'Keep recipient count within carrier `submit_multi` limits (server `SubmitMulti` planned for v0.7.0).',
  },
  ESME_RINVDLNAME: {
    meaning: 'Invalid distribution list name in `submit_multi`.',
    note: 'Verify distribution list identifier configured on the SMSC.',
  },
  ESME_RINVDESTFLAG: {
    meaning: 'Invalid `dest_flag` in `submit_multi` (must be SME address or distribution list).',
    note: 'Check `submit_multi` destination entries.',
  },
  ESME_RINVSUBREP: {
    meaning: 'Invalid `submit_with_replace` (`replace_if_present_flag`) combination.',
    note: 'Keep `replace_if_present_flag = 0` unless explicitly supported by the carrier.',
  },
  ESME_RINVESMCLASS: {
    meaning: 'Invalid `esm_class` field data.',
    note: 'Check connector `esm_class` (default `0x03` store-and-forward) and UDHI bit `0x40` for multipart UDH.',
  },
  ESME_RCNTSUBDL: {
    meaning: 'Cannot submit to distribution list.',
    note: 'Carrier account lacks permission or distribution list does not exist.',
  },
  ESME_RSUBMITFAIL: {
    meaning: '`submit_sm` or `submit_multi` failed on the SMSC.',
    note: 'Permanent carrier rejection (often content filtering, blocked destination, or DLT/10DLC compliance). Check carrier logs or `0x001D` status text.',
  },
  ESME_RINVSRCTON: {
    meaning: 'Invalid `source_addr_ton`.',
    note: 'Review connector `source_addr_ton`, `auto_detect_ton_npi`, and `apply_ton_npi_on_unknown`.',
  },
  ESME_RINVSRCNPI: {
    meaning: 'Invalid `source_addr_npi`.',
    note: 'Alphanumeric senders (`TON=5`) normally require `NPI=0`; numeric senders use `NPI=1`.',
  },
  ESME_RINVDSTTON: {
    meaning: 'Invalid `dest_addr_ton`.',
    note: 'International MSISDNs typically require `dest_addr_ton = 1`.',
  },
  ESME_RINVDSTNPI: {
    meaning: 'Invalid `dest_addr_npi`.',
    note: 'International MSISDNs typically require `dest_addr_npi = 1` (ISDN/E.164).',
  },
  ESME_RINVSYSTYP: {
    meaning: 'Invalid `system_type` in bind PDU.',
    note: 'Check whether the carrier requires an empty `system_type` (`""`) or a specific token.',
  },
  ESME_RINVREPFLAG: {
    meaning: 'Invalid `replace_if_present_flag`.',
    note: 'Valid values are `0` (do not replace) or `1` (replace).',
  },
  ESME_RINVNUMMSGS: {
    meaning: 'Invalid number of messages.',
    note: 'Verify multi-message parameters and carrier account limits.',
  },
  ESME_RTHROTTLED: {
    meaning: 'Throttling error — ESME exceeded carrier TPS or window limit.',
    note: 'Transient; `smsg-rs` applies AIMD congestion backoff and retries up to 20 times (30 s). Lower `submit_throughput` or `max_window` to match carrier contract.',
  },
  ESME_RINVSCHED: {
    meaning: 'Invalid `schedule_delivery_time` (SMPP time format or out-of-window timestamp).',
    note: 'Check `sdt` format (16-char SMPP absolute/relative time); `smsg-rs` retries up to 2 times per retrial policy.',
  },
  ESME_RINVEXPIRY: {
    meaning: 'Invalid `validity_period` (expired, malformed, or exceeds carrier maximum).',
    note: 'Ensure `validity_period` is within carrier caps (many carriers cap at 24–72 hours).',
  },
  ESME_RINVDFTMSGID: {
    meaning: 'Predefined (`sm_default_msg_id`) message is invalid or not found.',
    note: 'Keep `sm_default_msg_id = 0` unless using SMSC canned templates.',
  },
  ESME_RX_T_APPN: {
    meaning: 'ESME Receiver Temporary App Error Code.',
    note: 'Transient application-side error; retried automatically by `smsg-rs`.',
  },
  ESME_RX_P_APPN: {
    meaning: 'ESME Receiver Permanent App Error Code.',
    note: 'Permanent application rejection; dead-lettered and refunded when `refund_on_permanent_failure = true`.',
  },
  ESME_RX_R_APPN: {
    meaning: 'ESME Receiver Reject Message Error Code.',
    note: 'Permanent rejection by receiver; dead-lettered and refunded.',
  },
  ESME_RQUERYFAIL: {
    meaning: '`query_sm` request failed.',
    note: 'Message ID may have been purged from the SMSC short-term store.',
  },
  ESME_RINVOPTPARSTREAM: {
    meaning: 'Error in the optional part (TLV stream) of the PDU body.',
    note: 'Inspect custom TLVs and carrier TLV expectations; check `send_more_messages_to_send`.',
  },
  ESME_ROPTPARNOTALLWD: {
    meaning: 'Optional Parameter (TLV) not allowed by this SMSC.',
    note: 'Very common when a carrier rejects `more_messages_to_send` (`0x0426`) on multipart submits — set `send_more_messages_to_send = false` on the connector (`jookies/jasmin#545`). Also check SAR vs UDH (`long_content_split = "udh"`).',
  },
  ESME_RINVPARLEN: {
    meaning: 'Invalid TLV Parameter Length.',
    note: 'Validate TLV value byte length against `TlvRule` (`Int1`=1, `Int2`=2, `Int4`=4, `Int8`=8, `COctetString` NUL-terminated).',
  },
  ESME_RMISSINGOPTPARAM: {
    meaning: 'Expected Optional Parameter (TLV) missing.',
    note: 'Often raised by regional compliance gateways (e.g. India TRAI DLT `0x1400`/`0x1401` or USSD `0x0501`). Pass required TLVs via `custom_tlvs` and enforce locally with `TlvRule.required = true`.',
  },
  ESME_RINVOPTPARAMVAL: {
    meaning: 'Invalid Optional Parameter (TLV) value.',
    note: 'Verify encoding (`COctetString` vs `OctetString` vs big-endian integer) and carrier-specific value constraints.',
  },
  ESME_RDELIVERYFAILURE: {
    meaning: 'Delivery Failure (used for `data_sm_resp` or permanent delivery failure).',
    note: 'Permanent failure; dead-lettered and refunded when `refund_on_permanent_failure = true`.',
  },
  ESME_RUNKNOWNERR: {
    meaning: 'Unknown error reported by the SMSC.',
    note: 'Permanent unless diagnosed with carrier; inspect `additional_status_info_text` (`0x001D`) if returned.',
  },
};

const TLV_META = {
  DEST_ADDR_SUBUNIT: { category: 'Addressing & Bearer', version: '3.4', type: 'Int1', desc: 'Destination SME subunit (0x01=MS Display, 0x02=Mobile Equipment, 0x03=Smart Card, 0x04=External Unit).' },
  DEST_NETWORK_TYPE: { category: 'Addressing & Bearer', version: '3.4', type: 'Int1', desc: 'Network technology of the destination SME (GSM, ANSI-136, IS-95, etc.).' },
  DEST_BEARER_TYPE: { category: 'Addressing & Bearer', version: '3.4', type: 'Int1', desc: 'Requested bearer type for delivery to destination (SMS, USSD, WAP, etc.).' },
  DEST_TELEMATICS_ID: { category: 'Addressing & Bearer', version: '3.4', type: 'Int2', desc: 'Telematics interworking protocol identifier for destination SME.' },
  SOURCE_ADDR_SUBUNIT: { category: 'Addressing & Bearer', version: '3.4', type: 'Int1', desc: 'Originating SME subunit.' },
  SOURCE_NETWORK_TYPE: { category: 'Addressing & Bearer', version: '3.4', type: 'Int1', desc: 'Network technology of the originating SME.' },
  SOURCE_BEARER_TYPE: { category: 'Addressing & Bearer', version: '3.4', type: 'Int1', desc: 'Bearer type over which the originating message arrived.' },
  SOURCE_TELEMATICS_ID: { category: 'Addressing & Bearer', version: '3.4', type: 'Int1', desc: 'Telematics interworking protocol identifier for originating SME.' },
  QOS_TIME_TO_LIVE: { category: 'Delivery & Receipts', version: '3.4', type: 'Int4', desc: 'Time-to-live in seconds for message retention at the SMSC.' },
  PAYLOAD_TYPE: { category: 'Payload & Multipart', version: '3.4', type: 'Int1', desc: 'Payload format indicator (`0x00` = default, `0x01` = WCMP).' },
  ADDITIONAL_STATUS_INFO_TEXT: { category: 'Delivery & Receipts', version: '3.4', type: 'COctetString', desc: 'Human-readable ASCII diagnostic explanation accompanying an error response.' },
  RECEIPTED_MESSAGE_ID: { category: 'Delivery & Receipts', version: '3.4', type: 'COctetString', desc: 'SMSC message ID referenced by a delivery receipt (`deliver_sm` / `data_sm`). Parsed automatically by `smsg-sms` (including TLV-only DLRs).' },
  MS_MSG_WAIT_FACILITIES: { category: 'Messaging Indicators', version: '3.4', type: 'Int1', desc: 'Controls MWI (Message Waiting Indicator) voicemail/fax/email icon on the handset.' },
  PRIVACY_INDICATOR: { category: 'Messaging Indicators', version: '3.4', type: 'Int1', desc: 'Message privacy level (0=Not Restricted, 1=Restricted, 2=Confidential, 3=Secret).' },
  SOURCE_SUBADDRESS: { category: 'Addressing & Bearer', version: '3.4', type: 'OctetString', desc: 'Subaddress of the originating SME (preserved losslessly by `smsg-smpp` even for unknown subaddress type tags).' },
  DEST_SUBADDRESS: { category: 'Addressing & Bearer', version: '3.4', type: 'OctetString', desc: 'Subaddress of the destination SME (preserved losslessly by `smsg-smpp`).' },
  USER_MESSAGE_REFERENCE: { category: 'Correlation & Routing', version: '3.4', type: 'Int2', desc: 'ESME-assigned 16-bit application message reference echoed on receipts.' },
  USER_RESPONSE_CODE: { category: 'Correlation & Routing', version: '3.4', type: 'Int1', desc: 'Application-specific response code in MO/reply flows.' },
  SOURCE_PORT: { category: 'Port Addressing', version: '3.4', type: 'Int2', desc: 'Originating application port (e.g. `9200` for WAP Push).' },
  DESTINATION_PORT: { category: 'Port Addressing', version: '3.4', type: 'Int2', desc: 'Destination application port (e.g. `2948` for WAP Push SI/SL).' },
  SAR_MSG_REF_NUM: { category: 'Payload & Multipart', version: '3.4', type: 'Int2', desc: '16-bit Segmentation and Reassembly (SAR) reference number shared across parts. Emitted by `smsg-rs` when `long_content_split = "sar"` (default).' },
  LANGUAGE_INDICATOR: { category: 'Messaging Indicators', version: '3.4', type: 'Int1', desc: 'Language of the message (English, French, Spanish, German, Portuguese, etc.).' },
  SAR_TOTAL_SEGMENTS: { category: 'Payload & Multipart', version: '3.4', type: 'Int1', desc: 'Total number of segments (`1..255`) in a SAR-concatenated message.' },
  SAR_SEGMENT_SEQNUM: { category: 'Payload & Multipart', version: '3.4', type: 'Int1', desc: '1-based sequence number of the current segment in a SAR-concatenated message.' },
  SC_INTERFACE_VERSION: { category: 'Session & Flow Control', version: '3.4', type: 'Int1', desc: 'SMPP version supported by the SMSC (`0x34` = v3.4, `0x50` = v5.0), returned in `bind_*_resp`.' },
  CALLBACK_NUM_PRES_IND: { category: 'Callback & Voicemail', version: '3.4', type: 'Int1', desc: 'Presentation and screening indicator for `callback_num`.' },
  CALLBACK_NUM_ATAG: { category: 'Callback & Voicemail', version: '3.4', type: 'OctetString', desc: 'Alphanumeric display tag associated with `callback_num`.' },
  NUMBER_OF_MESSAGES: { category: 'Callback & Voicemail', version: '3.4', type: 'Int1', desc: 'Number of messages stored in a voicemail/maildrop box (`0..99`).' },
  CALLBACK_NUM: { category: 'Callback & Voicemail', version: '3.4', type: 'OctetString', desc: 'Callback telephone number associated with the message.' },
  DPF_RESULT: { category: 'Delivery & Receipts', version: '3.4', type: 'Int1', desc: 'Indicates whether Delivery Pending Flag (DPF) was set by the SMSC.' },
  SET_DPF: { category: 'Delivery & Receipts', version: '3.4', type: 'Int1', desc: 'Requests SMSC to set Delivery Pending Flag for alert notification.' },
  MS_AVAILABILITY_STATUS: { category: 'Delivery & Receipts', version: '3.4', type: 'Int1', desc: 'Handset availability status in `alert_notification` (0=Available, 1=Denied, 2=Unavailable).' },
  NETWORK_ERROR_CODE: { category: 'Delivery & Receipts', version: '3.4', type: 'OctetString', desc: 'Network-specific error code (standard 3 bytes: `network_type` + `u16` error code; `smsg-smpp` `NetworkErrorCode` tolerates non-standard 1/2/4-byte carrier variants).' },
  MESSAGE_PAYLOAD: { category: 'Payload & Multipart', version: '3.4', type: 'OctetString', desc: 'Carries message body up to 64 KB when `sm_length == 0`. Supported by `smsg-rs` for both MT payloads and long/TLV delivery receipts.' },
  DELIVERY_FAILURE_REASON: { category: 'Delivery & Receipts', version: '3.4', type: 'Int1', desc: 'Reason for `data_sm` delivery failure (0=Dest Unavailable, 1=Invalid Dest, 2=Temp Net Err, 3=Perm Net Err).' },
  MORE_MESSAGES_TO_SEND: { category: 'Payload & Multipart', version: '3.4', type: 'Int1', desc: 'Signals that additional segments follow (`1`) or this is the final segment (`0`). Controlled per connector via `send_more_messages_to_send` (set `false` if carrier rejects with `ESME_ROPTPARNOTALLWD`).' },
  MESSAGE_STATE: { category: 'Delivery & Receipts', version: '3.4', type: 'Int1', desc: 'Final/intermediate message state in delivery receipts (2=DELIVRD, 3=EXPIRED, 4=DELETED, 5=UNDELIV, 6=ACCEPTD, 7=UNKNOWN, 8=REJECTD). Parsed by `smsg-sms` for TLV-only DLRs.' },
  CONGESTION_STATE: { category: 'Session & Flow Control', version: '5.0', type: 'Int1', desc: 'SMPP v5.0 peer load indicator (`0`=idle, `1..79`=optimum, `80..99`=congested, `100`=max). Typed helper `CongestionState` in `smsg-smpp`.' },
  USSD_SERVICE_OP: { category: 'USSD & Interactive', version: '3.4', type: 'Int1', desc: 'USSD operation code (`0x00`=PSSD ind, `0x01`=PSSR ind, `0x02`=USSR req, `0x03`=USSN req, `0x10..0x13`=resp/conf). Typed helper `UssdServiceOp` in `smsg-smpp`.' },
  BROADCAST_CHANNEL_INDICATOR: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'Int1', desc: 'SMPP v5.0 Cell Broadcast channel indicator (preserved in codec; `broadcast_sm*` PDUs planned for v1.2+).' },
  BROADCAST_CONTENT_TYPE: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 Cell Broadcast content type.' },
  BROADCAST_CONTENT_TYPE_INFO: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 Cell Broadcast additional content type metadata.' },
  BROADCAST_MESSAGE_CLASS: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'Int1', desc: 'SMPP v5.0 Cell Broadcast message class.' },
  BROADCAST_REP_NUM: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'Int2', desc: 'SMPP v5.0 Cell Broadcast repetition count.' },
  BROADCAST_FREQUENCY_INTERVAL: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 Cell Broadcast repetition frequency interval.' },
  BROADCAST_AREA_IDENTIFIER: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 Cell Broadcast geographic area identifier.' },
  BROADCAST_ERROR_STATUS: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'Int4', desc: 'SMPP v5.0 Cell Broadcast per-area failure status.' },
  BROADCAST_AREA_SUCCESS: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'Int1', desc: 'SMPP v5.0 percentage of broadcast areas succeeded (`0..100`).' },
  BROADCAST_END_TIME: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'COctetString', desc: 'SMPP v5.0 Cell Broadcast end time.' },
  BROADCAST_SERVICE_GROUP: { category: 'SMPP v5.0 Cell Broadcast', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 Cell Broadcast service group.' },
  BILLING_IDENTIFICATION: { category: 'SMPP v5.0 Billing & Routing', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 billing metadata (`format_code: u8` + format-specific bytes). Typed helper `BillingIdentification` in `smsg-smpp`.' },
  SOURCE_NETWORK_ID: { category: 'SMPP v5.0 Billing & Routing', version: '5.0', type: 'COctetString', desc: 'SMPP v5.0 originating network ID (e.g. MCC/MNC or carrier code).' },
  DEST_NETWORK_ID: { category: 'SMPP v5.0 Billing & Routing', version: '5.0', type: 'COctetString', desc: 'SMPP v5.0 destination network ID (e.g. ported-to carrier ID).' },
  SOURCE_NODE_ID: { category: 'SMPP v5.0 Billing & Routing', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 originating gateway/node identifier (6 octets).' },
  DEST_NODE_ID: { category: 'SMPP v5.0 Billing & Routing', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 destination gateway/node identifier (6 octets).' },
  DEST_ADDR_NP_RESOLUTION: { category: 'SMPP v5.0 Number Portability', version: '5.0', type: 'Int1', desc: 'SMPP v5.0 MNP query status (0=not performed, 1=performed/not ported, 2=performed/ported).' },
  DEST_ADDR_NP_INFORMATION: { category: 'SMPP v5.0 Number Portability', version: '5.0', type: 'OctetString', desc: 'SMPP v5.0 raw MNP routing number / portability data.' },
  DEST_ADDR_NP_COUNTRY: { category: 'SMPP v5.0 Number Portability', version: '5.0', type: 'Int4', desc: 'SMPP v5.0 E.164 country code for number portability lookup.' },
  DISPLAY_TIME: { category: 'Messaging Indicators', version: '3.4', type: 'Int1', desc: 'Handset display duration hint (0=Temporary, 1=Default, 2=Invoke).' },
  SMS_SIGNAL: { category: 'Messaging Indicators', version: '3.4', type: 'Int2', desc: 'Alert tone/signal identifier on TIA/EIA-136 handsets.' },
  MS_VALIDITY: { category: 'Delivery & Receipts', version: '3.4', type: 'Int1', desc: 'Handset validity behavior (0=Store Indefinitely, 1=Power Down, 2=SID Registration, 3=Display Only).' },
  ALERT_ON_MESSAGE_DELIVERY: { category: 'Messaging Indicators', version: '3.4', type: 'OctetString', desc: 'Requests handset alert upon delivery (0 or 1 byte).' },
  ITS_REPLY_TYPE: { category: 'USSD & Interactive', version: '3.4', type: 'Int1', desc: 'Interactive Teleservice (ITS) reply method.' },
  ITS_SESSION_INFO: { category: 'USSD & Interactive', version: '3.4', type: 'OctetString', desc: 'Interactive/USSD 2-byte session control (session number + sequence/end-of-session indicator).' },
};

// ---------------------------------------------------------------------------
// 2. Parsers
// ---------------------------------------------------------------------------

function parseStatusCodes(statusSrc, egressSrc) {
  const constRe = /pub const (ESME_[A-Z0-9_]+):\s*u32\s*=\s*(0x[0-9A-Fa-f_]+);/g;
  const codes = [];
  let m;
  while ((m = constRe.exec(statusSrc)) !== null) {
    const name = m[1];
    const hexRaw = m[2].replace(/_/g, '');
    const value = Number.parseInt(hexRaw, 16);
    codes.push({
      name,
      value,
      hex: `0x${value.toString(16).toUpperCase().padStart(8, '0')}`,
    });
  }

  // Parse CommandStatus::is_retryable() variants
  const isRetryableBlock = statusSrc.match(/pub const fn is_retryable\(self\) -> bool\s*\{([\s\S]*?)\n\s*\}/);
  const retryableVariants = new Set();
  if (isRetryableBlock) {
    const varRe = /Self::([A-Za-z0-9_]+)/g;
    let vm;
    while ((vm = varRe.exec(isRetryableBlock[1])) !== null) {
      retryableVariants.add(vm[1]);
    }
  }

  // Map enum variant -> ESME_* const via from_u32
  const variantToConst = new Map();
  const fromU32Block = statusSrc.match(/impl CommandStatus[\s\S]*?pub const fn from_u32\(v: u32\) -> Self\s*\{([\s\S]*?)\n\s*\}/);
  if (fromU32Block) {
    const mapRe = /Self::(ESME_[A-Z0-9_]+)\s*=>\s*Self::([A-Za-z0-9_]+)/g;
    let mm;
    while ((mm = mapRe.exec(fromU32Block[1])) !== null) {
      variantToConst.set(mm[2], mm[1]);
    }
  }
  const smppRetryableConsts = new Set([...retryableVariants].map((v) => variantToConst.get(v)).filter(Boolean));

  // Parse submit_error_retrial_policy() from crates/smsg-engine/src/egress.rs
  const policyMap = new Map();
  const policyBlock = egressSrc.match(/pub fn submit_error_retrial_policy\([\s\S]*?\{([\s\S]*?)\n\}/);
  if (policyBlock) {
    const armRe = /(0x[0-9A-Fa-f_]+)\s*=>\s*Some\(\((\d+),\s*(\d+)\)\)/g;
    let pm;
    while ((pm = armRe.exec(policyBlock[1])) !== null) {
      const val = Number.parseInt(pm[1].replace(/_/g, ''), 16);
      policyMap.set(val, {
        maxRetries: Number.parseInt(pm[2], 10),
        delaySecs: Number.parseInt(pm[3], 10),
      });
    }
  }

  return codes.map((c) => {
    const policy = policyMap.get(c.value) || null;
    return {
      ...c,
      smppRetryable: smppRetryableConsts.has(c.name),
      egressPolicy: policy,
    };
  });
}

function parseTlvs(tlvSrc) {
  const modMatch = tlvSrc.match(/pub mod tlv_tag\s*\{([\s\S]*?)\n\}/);
  if (!modMatch) {
    throw new Error('Could not locate `pub mod tlv_tag` in crates/smsg-smpp/src/tlv.rs');
  }
  const constRe = /pub const ([A-Z0-9_]+):\s*u16\s*=\s*(0x[0-9A-Fa-f_]+);/g;
  const tags = [];
  let vendorRange = { start: '0x1400', end: '0x3FFF' };
  let m;
  while ((m = constRe.exec(modMatch[1])) !== null) {
    const name = m[1];
    const value = Number.parseInt(m[2].replace(/_/g, ''), 16);
    const hex = `0x${value.toString(16).toUpperCase().padStart(4, '0')}`;
    if (name === 'VENDOR_SPECIFIC_START') {
      vendorRange.start = hex;
      continue;
    }
    if (name === 'VENDOR_SPECIFIC_END') {
      vendorRange.end = hex;
      continue;
    }
    tags.push({ name, snake: name.toLowerCase(), value, hex });
  }
  return { tags, vendorRange };
}

// ---------------------------------------------------------------------------
// 3. Markdown Generators
// ---------------------------------------------------------------------------

function generateStatusMarkdown(codes) {
  const retryableList = codes.filter((c) => c.egressPolicy !== null);

  const rows = codes
    .map((c) => {
      const meta = STATUS_META[c.name] || {
        meaning: 'SMPP command status code.',
        note: 'Consult carrier SMPP specification.',
      };
      let handling;
      if (c.value === 0) {
        handling = 'Success (settles late bill & registers DLR)';
      } else if (c.egressPolicy) {
        handling = `**Transient retry** (${c.egressPolicy.maxRetries}× every ${c.egressPolicy.delaySecs}s), then DLQ + refund*`;
      } else {
        handling = 'Permanent → DLQ + refund*';
      }
      return `| \`${c.hex}\` | \`${c.name}\` | ${meta.meaning} | ${handling} | ${meta.note} |`;
    })
    .join('\n');

  const retrySummaryRows = retryableList
    .map((c) => {
      const p = c.egressPolicy;
      const inCodec = c.smppRetryable ? 'Yes' : 'Egress policy only';
      return `| \`${c.hex}\` | \`${c.name}\` | ${p.maxRetries} | ${p.delaySecs}s | ${inCodec} |`;
    })
    .join('\n');

  return `---
title: SMPP Status Codes (ESME_*)
description: Complete SMPP v3.4 and v5.0 command_status reference auto-generated from smsg-rs source, including transient retry policies, permanent-failure billing refunds, and carrier troubleshooting notes.
---

<!-- AUTO-GENERATED by site/scripts/generate-smpp-reference.mjs — DO NOT EDIT BY HAND.
     Sources: crates/smsg-smpp/src/status.rs & crates/smsg-engine/src/egress.rs -->

This reference lists all **${codes.length} SMPP v3.4 / v5.0 \`command_status\` (\`ESME_*\`) codes** implemented in \`crates/smsg-smpp/src/status.rs\`, together with how \`smsg-rs\`'s egress engine (\`crates/smsg-engine/src/egress.rs\`) classifies each code as **transient-retryable** or **permanent**. Unknown vendor/carrier status codes are preserved losslessly via \`CommandStatus::Other(u32)\`.

## How \`smsg-rs\` Handles Upstream \`submit_sm_resp\` Errors

When an upstream SMSC returns a non-zero \`command_status\`:

1. **Transient Retryable Codes:** \`smsg-rs\` schedules a durable \`RetryAt\` in the WAL / JetStream queue according to \`submit_error_retrial_policy()\`. If all retries are exhausted, the part is moved to the Dead-Letter Queue (DLQ).
2. **Permanent Failure Codes:** The part is immediately dead-lettered (recorded in the DLQ and optional CDR \`dead_lettered\` event) without wasting carrier retries.
3. **Automatic Billing Refunds (\`*\`):** When \`[compat].refund_on_permanent_failure = true\` (the default since \`v0.5.0\`, fixing \`jookies/jasmin#603\`), any permanent carrier rejection, exhausted retry dead-letter, or validity expiration automatically refunds the user's upfront charge and \`submit_sm_count\`. See [DLR Rendezvous & Billing](/architecture/dlr-and-billing/) and [Configuration Reference](/reference/configuration/).

### Active Egress Retry Policy

| Hex | Status Name | Max Retries | Backoff Delay | \`CommandStatus::is_retryable()\` |
|---|---|---:|---:|---|
${retrySummaryRows}

:::tip[Throttling & AIMD Congestion Control]
When a carrier returns \`ESME_RTHROTTLED\` (\`0x00000058\`), \`smsg-rs\` increments \`smppc_throttled_error_count{cid="..."}\` and retries up to 20 times at 30-second intervals. If throttling persists, lower the connector's \`submit_throughput\` or \`max_window\` via \`PATCH /admin/connectors/smpp/{cid}\` (see [Admin API](/reference/api-admin/)).
:::

## Complete SMPP \`command_status\` Table

| Hex Code | Symbolic Name | Protocol Meaning | \`smsg-rs\` Egress Handling | Carrier Troubleshooting Notes |
|---|---|---|---|---|
${rows}

## Related References

- [SMPP Optional Parameters (TLVs)](/reference/smpp-tlvs/) — Standard v3.4/v5.0 and vendor TLV tags (\`0x0005\`–\`0x3FFF\`).
- [Carrier Interoperability Guide](/guides/carrier-interop/) — Fixing \`ESME_ROPTPARNOTALLWD\` (\`0x0426\`), TON/NPI rejections, and DLR ID mismatches.
- [DLR Rendezvous & Billing](/architecture/dlr-and-billing/) — How permanent-failure refunds and DLQ transitions work.
`;
}

function generateTlvMarkdown({ tags, vendorRange }) {
  const categoriesOrder = [
    'Payload & Multipart',
    'Delivery & Receipts',
    'USSD & Interactive',
    'Session & Flow Control',
    'Addressing & Bearer',
    'Port Addressing',
    'Messaging Indicators',
    'Correlation & Routing',
    'Callback & Voicemail',
    'SMPP v5.0 Billing & Routing',
    'SMPP v5.0 Number Portability',
    'SMPP v5.0 Cell Broadcast',
  ];

  const grouped = new Map();
  for (const cat of categoriesOrder) {
    grouped.set(cat, []);
  }
  for (const tag of tags) {
    const meta = TLV_META[tag.name] || {
      category: 'Other',
      version: '3.4',
      type: 'OctetString',
      desc: 'Standard SMPP optional parameter.',
    };
    if (!grouped.has(meta.category)) {
      grouped.set(meta.category, []);
    }
    grouped.get(meta.category).push({ ...tag, ...meta });
  }

  let sections = '';
  for (const [category, items] of grouped.entries()) {
    if (items.length === 0) continue;
    const rows = items
      .map(
        (t) =>
          `| \`${t.hex}\` | \`${t.snake}\` | v${t.version} | \`${t.type}\` | ${t.desc} |`,
      )
      .join('\n');
    sections += `### ${category}\n\n| Hex Tag | Parameter Name | SMPP | Wire Type | Description & \`smsg-rs\` Behavior |\n|---|---|---|---|---|\n${rows}\n\n`;
  }

  return `---
title: SMPP Optional Parameters (TLVs)
description: Complete SMPP v3.4, v5.0, and vendor-specific TLV tag catalog auto-generated from smsg-rs source, including SAR, USSD, message_payload, more_messages_to_send, and custom TLV rules.
---

<!-- AUTO-GENERATED by site/scripts/generate-smpp-reference.mjs — DO NOT EDIT BY HAND.
     Source: crates/smsg-smpp/src/tlv.rs -->

This catalog lists all **${tags.length} named SMPP v3.4 / v5.0 TLV tags** defined in \`crates/smsg-smpp/src/tlv.rs\`, plus the vendor-specific TLV range (\`${vendorRange.start}\`–\`${vendorRange.end}\`). Unknown and vendor-specific TLVs are preserved losslessly as raw \`Bytes\` through \`smsg-smpp\`'s codec and can be passed via HTTP, REST, gRPC, or SMPP.

## Typed TLV Helpers in \`smsg-smpp\`

| Helper | Tag(s) | Purpose |
|---|---|---|
| \`UssdServiceOp\` | \`0x0501\` (\`ussd_service_op\`) | Typed USSD operations: \`0x00\` PSSD ind, \`0x01\` PSSR ind, \`0x02\` USSR req, \`0x03\` USSN req, \`0x10..0x13\` resp/conf. |
| \`CongestionState\` | \`0x0428\` (\`congestion_state\`) | SMPP v5.0 peer load bands: \`0\` idle, \`1..79\` optimum, \`80..100\` congested. |
| \`BillingIdentification\` | \`0x060B\` (\`billing_identification\`) | SMPP v5.0 1-byte \`format_code\` + format-specific billing payload. |
| \`NetworkErrorCode\` | \`0x0423\` (\`network_error_code\`) | Lenient parser tolerating standard 3-byte and non-standard 1/2/4-byte carrier payloads. |
| \`WapPushUdh\` | UDH \`06 05 04 0B 84 23 F0\` | Standard 16-bit WDP port-addressing UDH (\`dest_port = 2948\`, \`src_port = 9200\`) for WAP Push SI/SL. |

## Vendor-Specific TLV Range (\`${vendorRange.start}\`–\`${vendorRange.end}\`)

Tags in \`${vendorRange.start}..=${vendorRange.end}\` are reserved by the SMPP specification for carrier and regulatory extensions (such as India TRAI DLT \`0x1400\` PE ID, \`0x1401\` Template ID, \`0x1402\` Telemarketer ID, \`0x1403\` Hash). \`smsg-rs\` supports passing arbitrary TLVs per message and validating them per connector with \`SmppClientConfig.custom_tlvs\` (\`TlvRule\`).

### Passing Custom TLVs via API

\`\`\`bash
# Legacy HTTP (:1401) — JSON object format {"0xTAG:ValueType": "value"}
curl -G "http://127.0.0.1:1401/send" \\
  --data-urlencode "username=demo" \\
  --data-urlencode "password=secret" \\
  --data-urlencode "to=919876543210" \\
  --data-urlencode "from=ACMEIN" \\
  --data-urlencode "content=Your OTP is 482910" \\
  --data-urlencode 'custom_tlvs={"0x1400:COctetString":"110100000001","0x1401:COctetString":"110700000002"}'
\`\`\`

Supported \`TlvValueType\` values: \`Int1\`, \`Int2\`, \`Int4\`, \`Int8\`, \`OctetString\`, and \`COctetString\` (auto-appends trailing \`0x00\` NUL byte on encode if absent).

### Enforcing Connector \`TlvRule\` Validation & Routing on TLVs

You can require or validate TLVs on an upstream SMPP connector via \`POST /admin/connectors/smpp\` (see [Carrier Interoperability Guide](/guides/carrier-interop/)) and route on TLV presence or exact hex value using the native \`Tlv\` filter (see [Routing Cookbook](/guides/routing-cookbook/)):

\`\`\`json
{
  "Tlv": {
    "tag": 1281,
    "value_hex": "02"
  }
}
\`\`\`

*(Decimal \`1281\` = \`0x0501\` \`ussd_service_op\`, value \`0x02\` = USSR request.)*

## Complete Standard TLV Tag Catalog

${sections}## Related References

- [SMPP Status Codes](/reference/smpp-status-codes/) — Full \`ESME_*\` table and retry policies.
- [Carrier Interoperability Guide](/guides/carrier-interop/) — USSD, Flash Class 0, WAP Push SI, \`0x0426\` toggle, and custom TLV rules.
- [Routing Cookbook](/guides/routing-cookbook/) — Matching and routing messages by TLV tag/value.
`;
}

// ---------------------------------------------------------------------------
// 4. Main
// ---------------------------------------------------------------------------

const statusSrc = readFileSync(STATUS_RS, 'utf8');
const egressSrc = readFileSync(EGRESS_RS, 'utf8');
const tlvSrc = readFileSync(TLV_RS, 'utf8');

const statusCodes = parseStatusCodes(statusSrc, egressSrc);
const tlvData = parseTlvs(tlvSrc);

if (statusCodes.length < 40) {
  throw new Error(`Expected >= 40 SMPP status codes, parsed ${statusCodes.length}`);
}
if (tlvData.tags.length < 50) {
  throw new Error(`Expected >= 50 SMPP TLV tags, parsed ${tlvData.tags.length}`);
}

mkdirSync(OUT_DIR, { recursive: true });

const statusOut = resolve(OUT_DIR, 'smpp-status-codes.md');
const tlvOut = resolve(OUT_DIR, 'smpp-tlvs.md');

writeFileSync(statusOut, generateStatusMarkdown(statusCodes), 'utf8');
writeFileSync(tlvOut, generateTlvMarkdown(tlvData), 'utf8');

console.log(
  `Generated ${statusCodes.length} SMPP status codes -> ${statusOut}\n` +
    `Generated ${tlvData.tags.length} SMPP TLV tags -> ${tlvOut}`,
);
