#!/usr/bin/env node
/**
 * Zero-dependency OpenAPI 3.1.0 & gRPC v2 Reference Sync Generator for smsg-rs Starlight docs.
 *
 * Keeps published API specs and docs strictly synchronized with repository source of truth:
 *   1. Copies crates/smsg-http/openapi/v2.json -> site/public/openapi/v2.json
 *      (validating JSON syntax, OpenAPI 3.1.0 version, and non-empty paths).
 *   2. Parses proto/smsg/v2/gateway.proto and buf.yaml ->
 *      site/src/content/docs/reference/grpc-v2.md
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const SITE_DIR = resolve(__dirname, '..');
const REPO_ROOT = resolve(SITE_DIR, '..');

const OPENAPI_SRC = resolve(REPO_ROOT, 'crates/smsg-http/openapi/v2.json');
const OPENAPI_DEST = resolve(SITE_DIR, 'public/openapi/v2.json');
const PROTO_SRC = resolve(REPO_ROOT, 'proto/smsg/v2/gateway.proto');
const BUF_YAML_SRC = resolve(REPO_ROOT, 'buf.yaml');
const GRPC_DOC_DEST = resolve(SITE_DIR, 'src/content/docs/reference/grpc-v2.md');

// ---------------------------------------------------------------------------
// 1. Sync OpenAPI 3.1.0 Spec
// ---------------------------------------------------------------------------

function syncOpenApiSpec() {
  const raw = readFileSync(OPENAPI_SRC, 'utf8');
  let spec;
  try {
    spec = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${OPENAPI_SRC}: ${err.message}`);
  }

  if (spec.openapi !== '3.1.0') {
    throw new Error(
      `Expected OpenAPI version "3.1.0" in ${OPENAPI_SRC}, found ${JSON.stringify(spec.openapi)}`,
    );
  }

  const pathCount = spec.paths && typeof spec.paths === 'object' ? Object.keys(spec.paths).length : 0;
  if (pathCount === 0) {
    throw new Error(`OpenAPI spec ${OPENAPI_SRC} contains no paths`);
  }

  mkdirSync(dirname(OPENAPI_DEST), { recursive: true });
  writeFileSync(OPENAPI_DEST, raw.endsWith('\n') ? raw : `${raw}\n`, 'utf8');
  return { version: spec.openapi, pathCount };
}

// ---------------------------------------------------------------------------
// 2. Parse proto/smsg/v2/gateway.proto (zero-dependency Proto3 parser)
// ---------------------------------------------------------------------------

function parseProto(source) {
  const lines = source.split(/\r?\n/);
  let syntax = '';
  let pkg = '';
  const services = [];
  const enums = [];
  const messages = [];

  let i = 0;
  let pendingComments = [];

  function flushComments() {
    const text = pendingComments.join(' ').trim();
    pendingComments = [];
    return text;
  }

  while (i < lines.length) {
    const rawLine = lines[i].trim();
    i += 1;

    if (!rawLine) {
      pendingComments = [];
      continue;
    }

    if (rawLine.startsWith('//')) {
      pendingComments.push(rawLine.replace(/^\/\/\s?/, '').trim());
      continue;
    }

    const syntaxMatch = rawLine.match(/^syntax\s*=\s*"([^"]+)"\s*;/);
    if (syntaxMatch) {
      syntax = syntaxMatch[1];
      pendingComments = [];
      continue;
    }

    const pkgMatch = rawLine.match(/^package\s+([a-zA-Z0-9_.]+)\s*;/);
    if (pkgMatch) {
      pkg = pkgMatch[1];
      pendingComments = [];
      continue;
    }

    const serviceMatch = rawLine.match(/^service\s+([A-Za-z0-9_]+)\s*\{/);
    if (serviceMatch) {
      const service = {
        name: serviceMatch[1],
        doc: flushComments(),
        rpcs: [],
      };
      let rpcComments = [];
      while (i < lines.length) {
        const inner = lines[i].trim();
        i += 1;
        if (inner === '}') break;
        if (!inner) {
          rpcComments = [];
          continue;
        }
        if (inner.startsWith('//')) {
          rpcComments.push(inner.replace(/^\/\/\s?/, '').trim());
          continue;
        }
        const rpcMatch = inner.match(
          /^rpc\s+([A-Za-z0-9_]+)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*;/,
        );
        if (rpcMatch) {
          service.rpcs.push({
            name: rpcMatch[1],
            clientStreaming: Boolean(rpcMatch[2]),
            requestType: rpcMatch[3],
            serverStreaming: Boolean(rpcMatch[4]),
            responseType: rpcMatch[5],
            doc: rpcComments.join(' ').trim(),
          });
          rpcComments = [];
        }
      }
      services.push(service);
      continue;
    }

    const enumMatch = rawLine.match(/^enum\s+([A-Za-z0-9_]+)\s*\{/);
    if (enumMatch) {
      const en = {
        name: enumMatch[1],
        doc: flushComments(),
        values: [],
      };
      let valComments = [];
      while (i < lines.length) {
        const inner = lines[i].trim();
        i += 1;
        if (inner === '}') break;
        if (!inner) {
          valComments = [];
          continue;
        }
        if (inner.startsWith('//')) {
          valComments.push(inner.replace(/^\/\/\s?/, '').trim());
          continue;
        }
        const valMatch = inner.match(/^([A-Z0-9_]+)\s*=\s*(-?\d+)\s*;/);
        if (valMatch) {
          en.values.push({
            name: valMatch[1],
            number: Number(valMatch[2]),
            doc: valComments.join(' ').trim(),
          });
          valComments = [];
        }
      }
      enums.push(en);
      continue;
    }

    const msgMatch = rawLine.match(/^message\s+([A-Za-z0-9_]+)\s*\{(\})?/);
    if (msgMatch) {
      const msg = {
        name: msgMatch[1],
        doc: flushComments(),
        fields: [],
      };
      if (!msgMatch[2]) {
        let fieldComments = [];
        while (i < lines.length) {
          const inner = lines[i].trim();
          i += 1;
          if (inner === '}') break;
          if (!inner) {
            fieldComments = [];
            continue;
          }
          if (inner.startsWith('//')) {
            fieldComments.push(inner.replace(/^\/\/\s?/, '').trim());
            continue;
          }
          const fieldMatch = inner.match(
            /^(?:(optional|repeated)\s+)?([A-Za-z0-9_.]+)\s+([a-zA-Z0-9_]+)\s*=\s*(\d+)\s*;/,
          );
          if (fieldMatch) {
            msg.fields.push({
              label: fieldMatch[1] || 'singular',
              type: fieldMatch[2],
              name: fieldMatch[3],
              number: Number(fieldMatch[4]),
              doc: fieldComments.join(' ').trim(),
            });
            fieldComments = [];
          }
        }
      }
      messages.push(msg);
      continue;
    }

    pendingComments = [];
  }

  return { syntax, pkg, services, enums, messages };
}

// ---------------------------------------------------------------------------
// 3. Domain annotations (augmenting parsed proto definitions)
// ---------------------------------------------------------------------------

const RPC_META = {
  Ping: {
    auth: 'None',
    scope: '—',
    summary: 'Liveness probe returning `smsg-rs/PONG`.',
  },
  GetBalance: {
    auth: 'Required',
    scope: '`balance:read`',
    summary: 'Query live fixed-point user balance (`balance_micros`) and `sms_count` quota.',
  },
  CheckRate: {
    auth: 'Required',
    scope: '`rate:read`',
    summary: 'Dry-run MT route resolution and segment estimation without charging.',
  },
  Submit: {
    auth: 'Required',
    scope: '`messages:write`',
    summary: 'Unary single MT submission with optional `idempotency_key` deduplication.',
  },
  SubmitBatch: {
    auth: 'Required',
    scope: '`messages:write`',
    summary: 'Unary batch MT submission (up to `[grpc].max_batch_size`, default `10000`).',
  },
  StreamSubmit: {
    auth: 'Required',
    scope: '`messages:write`',
    summary:
      'Bidirectional pipelined MT streaming (up to `[grpc].stream_max_in_flight`, default `256` concurrent per stream).',
  },
  GetMessageStatus: {
    auth: 'Required',
    scope: '`messages:read`',
    summary:
      'Unified MT status and carrier DLR lookup across live DLR state and persistent CDR `submit_log` (scoped to caller UID).',
  },
};

const ENUM_VALUE_NOTES = {
  DLR_METHOD_UNSPECIFIED: 'Use gateway default (`POST`).',
  DLR_METHOD_GET: 'Deliver outbound HTTP DLR callback via `GET` query parameters.',
  DLR_METHOD_POST: 'Deliver outbound HTTP DLR callback via `POST` form/JSON body.',
  TLV_VALUE_TYPE_UNSPECIFIED: 'Unspecified (rejected if supplied in a `CustomTlvProto`).',
  TLV_VALUE_TYPE_OCTET_STRING: 'Raw binary bytes.',
  TLV_VALUE_TYPE_C_OCTET_STRING: 'Null-terminated ASCII/C-string bytes.',
  TLV_VALUE_TYPE_UINT8: '1-byte big-endian unsigned integer.',
  TLV_VALUE_TYPE_UINT16: '2-byte big-endian unsigned integer.',
  TLV_VALUE_TYPE_UINT32: '4-byte big-endian unsigned integer.',
};

const FIELD_NOTES = {
  'PingResponse.message': 'Liveness banner (`"smsg-rs/PONG"`).',
  'BalanceResponse.balance_micros':
    'Account balance in fixed-point micro-units (`1` currency unit = `1,000,000` micros). Omitted when unlimited.',
  'BalanceResponse.sms_count': 'Remaining SMS segment quota. Omitted when unlimited.',
  'CustomTlvProto.tag': '16-bit SMPP optional TLV tag (e.g., `0x1400` = `5120`).',
  'CustomTlvProto.value_type': 'Encoding format (`TlvValueType` enum).',
  'CustomTlvProto.value': 'Raw encoded TLV payload bytes.',
  'SubmitRequest.client_ref':
    'Caller/campaign correlation ID echoed in `SubmitAck` and persisted in CDR `submit_log`.',
  'SubmitRequest.to': 'Destination MSISDN (required).',
  'SubmitRequest.from': 'Source address / Sender ID (falls back to user/connector default).',
  'SubmitRequest.content': 'UTF-8 message text (mutually exclusive with `raw_content`).',
  'SubmitRequest.raw_content': 'Raw binary payload bytes (alternative to `content`).',
  'SubmitRequest.coding':
    'SMPP `data_coding` (`0..=255`). Omitted enables automatic GSM-7 / UCS-2 detection.',
  'SubmitRequest.priority': 'SMPP priority flag (`0`–`3`).',
  'SubmitRequest.sdt': 'Scheduled delivery time (`YYYY-MM-DD HH:MM:SS` or SMPP time format).',
  'SubmitRequest.validity_period_mins': 'Message validity period in minutes.',
  'SubmitRequest.dlr': 'Request delivery receipt tracking.',
  'SubmitRequest.dlr_url': 'Outbound HTTP DLR callback URL (SSRF-validated).',
  'SubmitRequest.dlr_level': 'DLR granularity: `1` (SMSC ack), `2` (terminal DLR), `3` (both).',
  'SubmitRequest.dlr_method': 'Outbound HTTP DLR callback method (`DlrMethod` enum).',
  'SubmitRequest.tags': 'Routing and webhook interceptor filter tags.',
  'SubmitRequest.custom_tlvs': 'Custom SMPP optional TLVs forwarded on `submit_sm`.',
  'SubmitRequest.idempotency_key':
    'Optional caller-supplied deduplication key (`1..=128` printable ASCII chars) preventing double-billing or duplicate MT dispatch on retry.',
  'SubmitResponse.message_id': 'Assigned UUIDv7 message identifier.',
  'SubmitResponse.parts': 'Number of SMPP segments queued.',
  'SubmitResponse.unit_rate_micros':
    'Per-segment charge rate in fixed-point micro-units (`1` unit = `1,000,000` micros).',
  'SubmitResponse.idempotency_replayed':
    '`true` when served from the idempotency cache without re-charging or re-queuing.',
  'SubmitAck.client_ref': 'Echoed `client_ref` from the originating `SubmitRequest`.',
  'SubmitAck.ok': '`true` when accepted; `false` when rejected.',
  'SubmitAck.message_id': 'Assigned UUIDv7 message identifier (when `ok = true`).',
  'SubmitAck.parts': 'Number of SMPP segments queued (when `ok = true`).',
  'SubmitAck.error': 'Human-readable error reason (when `ok = false`).',
  'SubmitAck.smpp_status': 'Mapped SMPP command status code (`0` = `ESME_ROK`).',
  'SubmitAck.unit_rate_micros':
    'Per-segment charge rate in fixed-point micro-units (`1` unit = `1,000,000` micros).',
  'SubmitAck.idempotency_replayed':
    '`true` when replayed from the idempotency deduplication cache.',
  'SubmitBatchRequest.messages': 'Batch of MT submission requests.',
  'SubmitBatchResponse.accepted': 'Count of accepted messages.',
  'SubmitBatchResponse.failed': 'Count of rejected messages.',
  'SubmitBatchResponse.results': 'Per-item acknowledgements in request order.',
  'RateRequest.to': 'Destination MSISDN (required).',
  'RateRequest.from': 'Source address / Sender ID.',
  'RateRequest.content': 'UTF-8 message text used to estimate segment count.',
  'RateRequest.raw_content': 'Raw binary payload used to estimate segment count.',
  'RateRequest.coding': 'SMPP `data_coding` (`0..=255`). Omitted enables auto-detection.',
  'RateRequest.priority': 'SMPP priority flag (`0`–`3`).',
  'RateRequest.validity_period_mins': 'Message validity period in minutes.',
  'RateRequest.tags': 'Routing filter tags.',
  'RateResponse.unit_rate_micros':
    'Matched per-segment route rate in fixed-point micro-units (`1` unit = `1,000,000` micros).',
  'RateResponse.submit_sm_count': 'Estimated number of SMPP segments.',
  'MessageStatusRequest.message_id': 'UUIDv7 message ID returned by `Submit` / `SubmitBatch` / `StreamSubmit`.',
  'MessageStatusResponse.message_id': 'UUIDv7 message identifier.',
  'MessageStatusResponse.client_ref': 'Caller-supplied correlation reference, if provided.',
  'MessageStatusResponse.source_addr': 'Resolved source address / Sender ID.',
  'MessageStatusResponse.dest_addr': 'Destination MSISDN.',
  'MessageStatusResponse.parts': 'Total SMPP segments submitted.',
  'MessageStatusResponse.status':
    'Unified message lifecycle state (e.g., `queued`, `sent`, `delivered`, `failed`, `expired`).',
  'MessageStatusResponse.smpp_status': 'Upstream SMPP `submit_sm_resp` status name, if available.',
  'MessageStatusResponse.connector_id': 'Selected upstream SMPP connector CID.',
  'MessageStatusResponse.smsc_msg_id': 'Carrier-assigned SMSC message ID.',
  'MessageStatusResponse.unit_rate_micros':
    'Per-segment charge rate in fixed-point micro-units (`1` unit = `1,000,000` micros).',
  'MessageStatusResponse.total_charge_micros':
    'Total billed charge (`unit_rate_micros * parts`) in fixed-point micro-units.',
  'MessageStatusResponse.created_at_unix': 'Unix timestamp (seconds) when the MT was accepted.',
  'MessageStatusResponse.dlr_status':
    'Normalized carrier DLR state (e.g., `DELIVRD`, `UNDELIV`, `EXPIRED`, `REJECTD`).',
  'MessageStatusResponse.dlr_err': 'Carrier DLR error code (e.g., `"000"`).',
  'MessageStatusResponse.dlr_received_at_unix':
    'Unix timestamp (seconds) when the terminal carrier DLR arrived.',
};

function escPipe(str) {
  return String(str || '').replace(/\|/g, '\\|');
}

function formatProtoType(field) {
  if (field.label === 'repeated') return `\`repeated ${field.type}\``;
  if (field.label === 'optional') return `\`optional ${field.type}\``;
  return `\`${field.type}\``;
}

function generateGrpcDoc(proto, bufYaml) {
  const service = proto.services[0];
  if (!service || service.name !== 'SmsgGateway') {
    throw new Error(`Expected service SmsgGateway in ${PROTO_SRC}`);
  }
  if (service.rpcs.length !== 7) {
    throw new Error(`Expected 7 RPCs in SmsgGateway, parsed ${service.rpcs.length}`);
  }

  const out = [];
  out.push('---');
  out.push('title: gRPC v2 Reference (:50051)');
  out.push(
    'description: Auto-generated reference for smsg.v2.SmsgGateway from proto/smsg/v2/gateway.proto covering all 7 RPCs, fixed-point *_micros schemas, revocable Bearer API key auth, grpc.health.v1, grpc.reflection.v1, and Buf breaking-change governance.',
  );
  out.push('---');
  out.push('');
  out.push(
    '<!-- AUTO-GENERATED by site/scripts/sync-api-specs.mjs from proto/smsg/v2/gateway.proto and buf.yaml. Do not hand-edit. -->',
  );
  out.push('');
  out.push(
    `\`smsg-rs\` serves the frozen **\`${proto.pkg}.${service.name}\`** gRPC v2 contract (\`${proto.syntax}\`) on \`:50051\` (\`[grpc].bind\`, with optional native \`rustls\` TLS and zero-downtime certificate hot-reload). This reference is generated directly from \`proto/smsg/v2/gateway.proto\` and \`buf.yaml\` on every site build.`,
  );
  out.push('');
  out.push(':::tip[v0.6.0 Frozen Wire Contract]');
  out.push(
    'All monetary fields use exact fixed-point **`int64 *_micros`** (`1` currency unit = `1,000,000` micros) to eliminate floating-point drift. Retry safety is built into `SubmitRequest.idempotency_key` with `idempotency_replayed` indicators on `SubmitResponse` and `SubmitAck`.',
  );
  out.push(':::');
  out.push('');
  out.push('---');
  out.push('');
  out.push('## Authentication & Metadata Headers');
  out.push('');
  out.push(
    'Every RPC except `Ping`, `grpc.health.v1.Health`, and `grpc.reflection.v1` authenticates via gRPC call metadata. Supported mechanisms (evaluated in order):',
  );
  out.push('');
  out.push('| Metadata Key | Format | Notes |');
  out.push('|---|---|---|');
  out.push(
    '| `authorization` | `Bearer smsg_live_<prefix>_<secret>` | **Recommended.** Revocable scoped API key provisioned via `POST /admin/api-keys`. Non-`smsg_live_` Bearer tokens are rejected with `UNAUTHENTICATED`. |',
  );
  out.push(
    '| `authorization` | `Basic <base64(username:password)>` | Standard HTTP Basic credentials validated through the lock-free `AuthCache` (Argon2id). |',
  );
  out.push(
    '| `x-username` + `x-password` | Plaintext metadata pair | Explicit credential headers for legacy clients. |',
  );
  out.push(
    '| `x-smsg-username` + `x-smsg-password` | Plaintext metadata pair | Namespaced fallback metadata headers. |',
  );
  out.push(
    '| `traceparent` | W3C Trace Context (`00-<trace>-<span>-<flags>`) | Optional distributed tracing context propagated through WAL/JetStream → SMSC → webhooks. |',
  );
  out.push(
    '| `x-forwarded-for` / `x-real-ip` | Client IP | Honored only when the TCP peer matches `[security].trusted_proxies` for IP allowlist & lockout checks. |',
  );
  out.push('');
  out.push('---');
  out.push('');
  out.push(`## Service \`${proto.pkg}.${service.name}\` (${service.rpcs.length} RPCs)`);
  out.push('');
  if (service.doc) {
    out.push(`> ${service.doc}`);
    out.push('');
  }
  out.push('| RPC | Mode | Request | Response | Auth / Scope | Description |');
  out.push('|---|---|---|---|---|---|');
  for (const rpc of service.rpcs) {
    const mode =
      rpc.clientStreaming && rpc.serverStreaming
        ? 'Bidi Stream'
        : rpc.clientStreaming
          ? 'Client Stream'
          : rpc.serverStreaming
            ? 'Server Stream'
            : 'Unary';
    const meta = RPC_META[rpc.name] || {
      auth: 'Required',
      scope: '—',
      summary: rpc.doc || '—',
    };
    const reqLabel = `${rpc.clientStreaming ? 'stream ' : ''}${rpc.requestType}`;
    const resLabel = `${rpc.serverStreaming ? 'stream ' : ''}${rpc.responseType}`;
    out.push(
      `| \`${rpc.name}\` | ${mode} | \`${reqLabel}\` | \`${resLabel}\` | ${meta.auth} (${meta.scope}) | ${escPipe(meta.summary)} |`,
    );
  }
  out.push('');
  out.push('---');
  out.push('');
  out.push('## Standard Infrastructure Services');
  out.push('');
  out.push(
    '`smsg-rs` mounts standard gRPC infrastructure services alongside `smsg.v2.SmsgGateway` on the same `:50051` listener:',
  );
  out.push('');
  out.push(
    '- **`grpc.health.v1.Health`** (`tonic-health`) — Reports `SERVING` for both the aggregate service `""` and `"smsg.v2.SmsgGateway"`, automatically flipping to `NOT_SERVING` on graceful `SIGTERM` drain for zero-downtime Kubernetes/Envoy probes.',
  );
  out.push(
    '- **`grpc.reflection.v1.ServerReflection`** (`tonic-reflection`) — Serves the compiled `FileDescriptorSet` for `smsg.v2` and `grpc.health.v1`, enabling schema-free discovery with `grpcurl`, Postman, Insomnia, and Buf Studio without shipping `.proto` files.',
  );
  out.push('');
  out.push('### `grpcurl` Examples (Using Server Reflection)');
  out.push('');
  out.push('```bash');
  out.push('# 1. Discover services & inspect methods via grpc.reflection.v1 (no -proto flag needed)');
  out.push('grpcurl -plaintext 127.0.0.1:50051 list');
  out.push('grpcurl -plaintext 127.0.0.1:50051 describe smsg.v2.SmsgGateway');
  out.push('');
  out.push('# 2. Check Kubernetes/Envoy gRPC readiness via grpc.health.v1.Health');
  out.push('grpcurl -plaintext -d \'{"service":"smsg.v2.SmsgGateway"}\' \\');
  out.push('  127.0.0.1:50051 grpc.health.v1.Health/Check');
  out.push('');
  out.push('# 3. Unauthenticated Ping');
  out.push('grpcurl -plaintext -d \'{}\' 127.0.0.1:50051 smsg.v2.SmsgGateway/Ping');
  out.push('');
  out.push('# 4. Unary Submit with revocable Bearer API key + Idempotency Key');
  out.push('grpcurl -plaintext \\');
  out.push('  -H "authorization: Bearer smsg_live_0123456789ab_..." \\');
  out.push('  -d \'{');
  out.push('    "client_ref": "otp-001",');
  out.push('    "to": "628123456789",');
  out.push('    "from": "SMSG",');
  out.push('    "content": "Your verification code is 482910",');
  out.push('    "dlr": true,');
  out.push('    "dlr_level": 2,');
  out.push('    "dlr_method": "DLR_METHOD_POST",');
  out.push('    "dlr_url": "https://hooks.example.com/dlr",');
  out.push('    "idempotency_key": "otp-req-9f4c2a1b"');
  out.push('  }\' \\');
  out.push('  127.0.0.1:50051 smsg.v2.SmsgGateway/Submit');
  out.push('');
  out.push('# 5. Query unified message & DLR status');
  out.push('grpcurl -plaintext \\');
  out.push('  -H "authorization: Bearer smsg_live_0123456789ab_..." \\');
  out.push('  -d \'{"message_id": "01960f3e-8b2a-7c4d-91a0-4e2b8f7c1234"}\' \\');
  out.push('  127.0.0.1:50051 smsg.v2.SmsgGateway/GetMessageStatus');
  out.push('');
  out.push('# 6. Check fixed-point balance & dry-run route rate');
  out.push('grpcurl -plaintext -H "authorization: Bearer smsg_live_0123456789ab_..." \\');
  out.push('  -d \'{}\' 127.0.0.1:50051 smsg.v2.SmsgGateway/GetBalance');
  out.push('grpcurl -plaintext -H "authorization: Bearer smsg_live_0123456789ab_..." \\');
  out.push('  -d \'{"to": "628123456789", "content": "Hello gRPC"}\' \\');
  out.push('  127.0.0.1:50051 smsg.v2.SmsgGateway/CheckRate');
  out.push('```');
  out.push('');
  out.push('---');
  out.push('');
  out.push(`## Enums (${proto.enums.length})`);
  out.push('');
  for (const en of proto.enums) {
    out.push(`### \`${en.name}\``);
    out.push('');
    if (en.doc) {
      out.push(en.doc);
      out.push('');
    }
    out.push('| Name | Number | Description |');
    out.push('|---|---:|---|');
    for (const val of en.values) {
      const desc = val.doc || ENUM_VALUE_NOTES[val.name] || '—';
      out.push(`| \`${val.name}\` | \`${val.number}\` | ${escPipe(desc)} |`);
    }
    out.push('');
  }

  out.push('---');
  out.push('');
  out.push(`## Message Schemas (${proto.messages.length})`);
  out.push('');
  for (const msg of proto.messages) {
    out.push(`### \`${msg.name}\``);
    out.push('');
    if (msg.doc) {
      out.push(msg.doc);
      out.push('');
    }
    if (msg.fields.length === 0) {
      out.push('*Empty message (`{}`).*');
      out.push('');
      continue;
    }
    out.push('| # | Field | Type | Description |');
    out.push('|---:|---|---|---|');
    for (const field of msg.fields) {
      const key = `${msg.name}.${field.name}`;
      const desc = FIELD_NOTES[key] || field.doc || '—';
      const highlight =
        field.name.endsWith('_micros') ||
        field.name === 'idempotency_key' ||
        field.name === 'idempotency_replayed'
          ? `**\`${field.name}\`**`
          : `\`${field.name}\``;
      out.push(`| ${field.number} | ${highlight} | ${formatProtoType(field)} | ${escPipe(desc)} |`);
    }
    out.push('');
  }

  out.push('---');
  out.push('');
  out.push('## Schema Governance (`buf.yaml`)');
  out.push('');
  out.push(
    'The `smsg.v2` protobuf contract is linted and guarded against wire-breaking changes in CI using [Buf](https://buf.build/) (`buf lint` and `buf breaking` against `main`).',
  );
  out.push('');
  out.push('```yaml title="buf.yaml"');
  out.push(bufYaml.trim());
  out.push('```');
  out.push('');
  out.push('```bash');
  out.push('# Run schema lint and breaking-change checks locally');
  out.push('buf lint');
  out.push('buf breaking --against ".git#branch=main"');
  out.push('```');
  out.push('');
  out.push('---');
  out.push('');
  out.push('## Load Testing `StreamSubmit`');
  out.push('');
  out.push(
    'Benchmark bidirectional streaming throughput with the built-in gRPC simulator (see [CLI & `smsgctl` Reference](/reference/cli-smsgctl/)):',
  );
  out.push('');
  out.push('```bash');
  out.push('smsg sim grpc \\');
  out.push('  --target http://127.0.0.1:50051 \\');
  out.push('  --username demo --password secret \\');
  out.push('  --streams 8 --in-flight 64 --duration-secs 10');
  out.push('```');
  out.push('');
  out.push('## Related References');
  out.push('');
  out.push('- [OpenAPI 3.1 Interactive Playground](/reference/api-playground/)');
  out.push('- [REST & Modern HTTP v2 API (:1402)](/reference/api-rest-v2/)');
  out.push('- [Admin REST API & Embedded UI (:8991)](/reference/api-admin/)');
  out.push('- [Configuration Reference (`[grpc]`)](/reference/configuration/)');
  out.push('');

  return out.join('\n');
}

// ---------------------------------------------------------------------------
// 4. Execute
// ---------------------------------------------------------------------------

const { version, pathCount } = syncOpenApiSpec();
const protoSource = readFileSync(PROTO_SRC, 'utf8');
const bufYaml = readFileSync(BUF_YAML_SRC, 'utf8');
const proto = parseProto(protoSource);
const grpcMarkdown = generateGrpcDoc(proto, bufYaml);

mkdirSync(dirname(GRPC_DOC_DEST), { recursive: true });
writeFileSync(GRPC_DOC_DEST, grpcMarkdown, 'utf8');

console.log(
  `[sync-api-specs] Synced OpenAPI ${version} (${pathCount} paths) -> public/openapi/v2.json`,
);
console.log(
  `[sync-api-specs] Generated src/content/docs/reference/grpc-v2.md (${proto.services[0].rpcs.length} RPCs, ${proto.enums.length} enums, ${proto.messages.length} messages)`,
);
