//! OpenAPI 3.1.0 specification generator for the `smsg-rs` modern REST `/v2` API
//! and Admin Management `/admin` API.

use serde_json::{Value, json};
use std::sync::OnceLock;

/// Builds the full OpenAPI 3.1.0 specification document as a [`serde_json::Value`].
pub fn openapi_spec_value() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "smsg-rs HTTP & Admin API",
            "version": env!("CARGO_PKG_VERSION"),
            "summary": "High-performance SMS gateway modern REST v2 and Admin Management APIs",
            "description": "OpenAPI 3.1.0 specification for smsg-rs covering the modern JSON REST /v2 API (mounted on :1402 alongside Jasmin REST) and the Admin Management /admin API (mounted on 127.0.0.1:8991). All /v2 error responses conform to RFC 9457 Problem Details (application/problem+json).",
            "license": {
                "name": "MIT",
                "identifier": "MIT"
            }
        },
        "servers": [
            {
                "url": "http://localhost:1402",
                "description": "Modern REST /v2 API listener"
            },
            {
                "url": "http://127.0.0.1:8991",
                "description": "Admin Management API listener"
            }
        ],
        "tags": [
            {
                "name": "Messages v2",
                "description": "Modern JSON SMS submission, batch submission, and delivery status lookup"
            },
            {
                "name": "Billing v2",
                "description": "Account balance and route rate estimation"
            },
            {
                "name": "Meta",
                "description": "OpenAPI schema discovery and readiness probes"
            },
            {
                "name": "Admin API Keys",
                "description": "Revocable Bearer API key lifecycle management"
            },
            {
                "name": "Admin TLS",
                "description": "Hot-reload TLS certificates across listeners"
            },
            {
                "name": "Admin DLQ",
                "description": "Dead-letter queue inspection, replay, and purge"
            },
            {
                "name": "Admin Users & Groups",
                "description": "Gateway group, user, session, and quota management"
            },
            {
                "name": "Admin Connectors",
                "description": "Upstream SMPP client and outbound HTTP connector management"
            },
            {
                "name": "Admin Routing & Interceptors",
                "description": "Filter, MT/MO route, dry-run route testing, and webhook interceptor rules"
            },
            {
                "name": "Admin Observability",
                "description": "Audit logs, CDR submit logs, analytics, cluster status, and live statistics"
            }
        ],
        "paths": build_paths(),
        "components": {
            "securitySchemes": {
                "BearerApiKey": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "smsg_live_<12-hex-prefix>_<48-hex-secret>",
                    "description": "Revocable gateway Bearer API key provisioned via POST /admin/api-keys. Tokens must start with 'smsg_live_'. Optional scopes: 'messages:write', 'messages:read', 'balance:read', 'rate:read', or '*' (empty scopes allow all)."
                },
                "BasicAuth": {
                    "type": "http",
                    "scheme": "basic",
                    "description": "HTTP Basic authentication using gateway user credentials (base64(username:password))."
                },
                "AdminBearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Static constant-time verified Admin API Bearer token."
                }
            },
            "parameters": {
                "IdempotencyKeyHeader": {
                    "name": "Idempotency-Key",
                    "in": "header",
                    "required": false,
                    "description": "Client-supplied idempotency key (1..=128 printable ASCII characters) to deduplicate retries without double-billing or duplicate SMS delivery. On POST /v2/messages:batch, acts as a prefix expanded per item as '<key>:<index>' when an item omits its own idempotency_key.",
                    "schema": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128
                    }
                },
                "TraceparentHeader": {
                    "name": "traceparent",
                    "in": "header",
                    "required": false,
                    "description": "Optional W3C Trace Context traceparent header for distributed tracing propagation.",
                    "schema": {
                        "type": "string"
                    }
                }
            },
            "schemas": build_schemas()
        }
    })
}

/// Returns the cached pretty-printed OpenAPI 3.1.0 JSON string (with trailing newline).
pub fn openapi_spec_json() -> &'static str {
    static SPEC: OnceLock<String> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut s = serde_json::to_string_pretty(&openapi_spec_value())
            .expect("OpenAPI spec must serialize cleanly");
        s.push('\n');
        s
    })
}

fn problem_response_ref(description: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "application/problem+json": {
                "schema": { "$ref": "#/components/schemas/ProblemDetails" }
            }
        }
    })
}

fn admin_error_response(description: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "application/json": {
                "schema": { "$ref": "#/components/schemas/AdminErrorResponse" }
            }
        }
    })
}

fn v2_security() -> Value {
    json!([
        { "BearerApiKey": [] },
        { "BasicAuth": [] }
    ])
}

fn admin_security() -> Value {
    json!([
        { "AdminBearerAuth": [] }
    ])
}

fn insert_paths(map: &mut serde_json::Map<String, Value>, val: Value) {
    if let Value::Object(entries) = val {
        map.extend(entries);
    }
}

fn build_paths() -> Value {
    let mut paths = serde_json::Map::new();
    insert_paths(&mut paths, build_v2_and_meta_paths());
    insert_paths(&mut paths, build_admin_core_paths());
    insert_paths(&mut paths, build_admin_routing_and_obs_paths());
    Value::Object(paths)
}

fn build_v2_and_meta_paths() -> Value {
    json!({
        "/v2/messages": {
            "post": {
                "operationId": "sendMessageV2",
                "summary": "Submit a single SMS message",
                "description": "Validates, charges, and durably enqueues an MT SMS message. Requires BearerApiKey (scope 'messages:write') or BasicAuth. Supports single-flight retry deduplication via the Idempotency-Key header or JSON idempotency_key field (conflicting values are rejected with 400 INVALID_REQUEST).",
                "tags": ["Messages v2"],
                "security": v2_security(),
                "parameters": [
                    { "$ref": "#/components/parameters/IdempotencyKeyHeader" },
                    { "$ref": "#/components/parameters/TraceparentHeader" }
                ],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/SendMessageRequest" }
                        }
                    }
                },
                "responses": {
                    "202": {
                        "description": "Message accepted for delivery (or replayed from idempotency cache).",
                        "headers": {
                            "Idempotency-Replayed": {
                                "description": "Set to 'true' when the response was replayed from the idempotency deduplication cache.",
                                "schema": { "type": "string", "enum": ["true"] }
                            },
                            "traceparent": {
                                "description": "Propagated W3C Trace Context header.",
                                "schema": { "type": "string" }
                            }
                        },
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/SendMessageResponse" }
                            }
                        }
                    },
                    "400": problem_response_ref("Invalid request payload, parameters, or conflicting idempotency key"),
                    "401": problem_response_ref("Missing, malformed, expired, or revoked credentials"),
                    "402": problem_response_ref("Insufficient account balance or SMS count quota"),
                    "403": problem_response_ref("Authenticated principal lacks required scope or user authorization"),
                    "422": problem_response_ref("No matching MT route found for destination"),
                    "429": problem_response_ref("User throughput rate limit exceeded"),
                    "500": problem_response_ref("Internal gateway error"),
                    "503": problem_response_ref("No bound upstream connector or required interceptor unavailable")
                }
            }
        },
        "/v2/messages:batch": {
            "post": {
                "operationId": "sendMessageBatchV2",
                "summary": "Submit a batch of SMS messages",
                "description": "Authenticates and verifies http_bulk authorization upfront, then processes each item independently. Requires BearerApiKey (scope 'messages:write') or BasicAuth. Per-item 'idempotency_key' takes precedence; otherwise an optional request-level 'Idempotency-Key' header is expanded as '<key>:<index>' (0-based).",
                "tags": ["Messages v2"],
                "security": v2_security(),
                "parameters": [
                    { "$ref": "#/components/parameters/IdempotencyKeyHeader" },
                    { "$ref": "#/components/parameters/TraceparentHeader" }
                ],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/BatchSendRequest" }
                        }
                    }
                },
                "responses": {
                    "202": {
                        "description": "Batch processed with per-item acceptance or RFC 9457-style error details.",
                        "headers": {
                            "traceparent": {
                                "description": "Propagated W3C Trace Context header shared across the batch.",
                                "schema": { "type": "string" }
                            }
                        },
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/BatchSendResponse" }
                            }
                        }
                    },
                    "400": problem_response_ref("Malformed JSON payload or batch item cap exceeded"),
                    "401": problem_response_ref("Missing, malformed, expired, or revoked credentials"),
                    "403": problem_response_ref("User lacks http_bulk authorization or API key lacks 'messages:write' scope")
                }
            }
        },
        "/v2/messages/{id}": {
            "get": {
                "operationId": "getMessageStatusV2",
                "summary": "Get message status and DLR state",
                "description": "Returns unified delivery status, carrier DLR state, and billing details for a message owned by the authenticated user. Requires BearerApiKey (scope 'messages:read') or BasicAuth.",
                "tags": ["Messages v2"],
                "security": v2_security(),
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": true,
                        "description": "Gateway message UUID returned by POST /v2/messages.",
                        "schema": { "type": "string" }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Message lifecycle, DLR, and billing status.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/MessageStatusResponse" }
                            }
                        }
                    },
                    "401": problem_response_ref("Missing, malformed, expired, or revoked credentials"),
                    "403": problem_response_ref("API key lacks 'messages:read' scope"),
                    "404": problem_response_ref("Message not found or owned by another user"),
                    "500": problem_response_ref("Internal gateway error")
                }
            }
        },
        "/v2/balance": {
            "get": {
                "operationId": "getBalanceV2",
                "summary": "Query live user balance and SMS count quota",
                "description": "Returns the authenticated user's live ledger balance (in micro-units and floating-point units) and remaining SMS count quota. Requires BearerApiKey (scope 'balance:read') or BasicAuth.",
                "tags": ["Billing v2"],
                "security": v2_security(),
                "responses": {
                    "200": {
                        "description": "Current live user balance and SMS count quota.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/BalanceResponse" }
                            }
                        }
                    },
                    "401": problem_response_ref("Missing, malformed, expired, or revoked credentials"),
                    "403": problem_response_ref("User lacks http_balance authorization or API key lacks 'balance:read' scope"),
                    "500": problem_response_ref("Internal gateway error")
                }
            }
        },
        "/v2/rate": {
            "post": {
                "operationId": "checkRateV2",
                "summary": "Estimate MT route rate and SMS segment count",
                "description": "Evaluates segmentation, MT interceptors (in rate_check mode), and MT route pricing without charging balance or enqueuing an SMS. Requires BearerApiKey (scope 'rate:read') or BasicAuth.",
                "tags": ["Billing v2"],
                "security": v2_security(),
                "parameters": [
                    { "$ref": "#/components/parameters/TraceparentHeader" }
                ],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/RateCheckRequest" }
                        }
                    }
                },
                "responses": {
                    "200": {
                        "description": "Computed per-segment unit rate and total SMS segment count.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/RateCheckResponse" }
                            }
                        }
                    },
                    "400": problem_response_ref("Invalid JSON body or validation error"),
                    "401": problem_response_ref("Missing, malformed, expired, or revoked credentials"),
                    "403": problem_response_ref("User lacks http_rate authorization or API key lacks 'rate:read' scope"),
                    "422": problem_response_ref("No matching MT route found"),
                    "503": problem_response_ref("MT interceptor unavailable")
                }
            }
        },
        "/openapi.json": {
            "get": {
                "operationId": "getOpenApiSpec",
                "summary": "Serve OpenAPI 3.1.0 specification",
                "tags": ["Meta"],
                "responses": {
                    "200": {
                        "description": "OpenAPI 3.1.0 JSON specification document.",
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" }
                            }
                        }
                    }
                }
            }
        },
        "/v2/openapi.json": {
            "get": {
                "operationId": "getOpenApiSpecV2Alias",
                "summary": "Serve OpenAPI 3.1.0 specification (/v2 alias)",
                "tags": ["Meta"],
                "responses": {
                    "200": {
                        "description": "OpenAPI 3.1.0 JSON specification document.",
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" }
                            }
                        }
                    }
                }
            }
        },
        "/readyz": {
            "get": {
                "operationId": "getReadiness",
                "summary": "Deep dependency readiness probe",
                "tags": ["Meta"],
                "responses": {
                    "200": {
                        "description": "Gateway is ready to serve traffic.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/ReadyzResponse" }
                            }
                        }
                    },
                    "503": {
                        "description": "Gateway is shutting down or a dependency is unhealthy.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/ReadyzResponse" }
                            }
                        }
                    }
                }
            }
        }
    })
}

fn build_admin_core_paths() -> Value {
    json!({
        "/admin/api-keys": {
            "post": {
                "operationId": "adminCreateApiKey",
                "summary": "Provision a revocable Bearer API key",
                "description": "Creates a cryptographically random 'smsg_live_...' API key bound to an existing gateway user. The plaintext token is returned ONLY ONCE in this response; only its BLAKE3 hash is persisted.",
                "tags": ["Admin API Keys"],
                "security": admin_security(),
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/CreateApiKeyRequest" }
                        }
                    }
                },
                "responses": {
                    "201": {
                        "description": "API key created with one-time plaintext token.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/CreateApiKeyResponse" }
                            }
                        }
                    },
                    "400": admin_error_response("Invalid UID, name, scopes, expires_at, or user not found"),
                    "401": admin_error_response("Unauthorized Admin Bearer token"),
                    "500": admin_error_response("Internal store error")
                }
            },
            "get": {
                "operationId": "adminListApiKeys",
                "summary": "List revocable Bearer API keys (redacted)",
                "description": "Lists persisted API key metadata (never returning hashes or plaintext tokens), optionally filtered by user UID.",
                "tags": ["Admin API Keys"],
                "security": admin_security(),
                "parameters": [
                    {
                        "name": "uid",
                        "in": "query",
                        "required": false,
                        "description": "Optional user UID filter.",
                        "schema": { "type": "string" }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Array of redacted API key records.",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "items": { "$ref": "#/components/schemas/ApiKeyRecord" }
                                }
                            }
                        }
                    },
                    "400": admin_error_response("Invalid uid query parameter"),
                    "401": admin_error_response("Unauthorized Admin Bearer token")
                }
            }
        },
        "/admin/api-keys/{id}": {
            "delete": {
                "operationId": "adminRevokeApiKey",
                "summary": "Revoke an API key immediately",
                "tags": ["Admin API Keys"],
                "security": admin_security(),
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": true,
                        "description": "API key UUID (key_id).",
                        "schema": { "type": "string" }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "API key revoked.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/RevokeApiKeyResponse" }
                            }
                        }
                    },
                    "401": admin_error_response("Unauthorized Admin Bearer token"),
                    "404": admin_error_response("API key not found or already revoked")
                }
            }
        },
        "/admin/tls/reload": {
            "post": {
                "operationId": "adminReloadTls",
                "summary": "Hot-reload TLS certificates across all registered listeners",
                "tags": ["Admin TLS"],
                "security": admin_security(),
                "responses": {
                    "200": {
                        "description": "All registered TLS listeners reloaded successfully.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/TlsReloadSummary" }
                            }
                        }
                    },
                    "401": admin_error_response("Unauthorized Admin Bearer token"),
                    "500": {
                        "description": "One or more TLS listeners failed to reload.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/TlsReloadSummary" }
                            }
                        }
                    }
                }
            }
        },
        "/admin/dlq": {
            "get": {
                "operationId": "adminListDlq",
                "summary": "List dead-lettered MT entries",
                "tags": ["Admin DLQ"],
                "security": admin_security(),
                "parameters": [
                    {
                        "name": "cid",
                        "in": "query",
                        "required": false,
                        "schema": { "type": "string" }
                    },
                    {
                        "name": "limit",
                        "in": "query",
                        "required": false,
                        "schema": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Array of DLQ entries.",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "items": { "$ref": "#/components/schemas/DlqEntry" }
                                }
                            }
                        }
                    },
                    "400": admin_error_response("Invalid cid filter"),
                    "401": admin_error_response("Unauthorized Admin Bearer token")
                }
            },
            "delete": {
                "operationId": "adminPurgeDlq",
                "summary": "Purge dead-lettered MT entries",
                "tags": ["Admin DLQ"],
                "security": admin_security(),
                "parameters": [
                    {
                        "name": "cid",
                        "in": "query",
                        "required": false,
                        "schema": { "type": "string" }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "DLQ purge result.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/DlqPurgeResponse" }
                            }
                        }
                    },
                    "400": admin_error_response("Invalid cid filter"),
                    "401": admin_error_response("Unauthorized Admin Bearer token")
                }
            }
        },
        "/admin/dlq/{id}/replay": {
            "post": {
                "operationId": "adminReplayDlq",
                "summary": "Replay a dead-lettered MT entry back into the active message log",
                "tags": ["Admin DLQ"],
                "security": admin_security(),
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": true,
                        "schema": { "type": "string" }
                    },
                    {
                        "name": "complimentary",
                        "in": "query",
                        "required": false,
                        "description": "When true, skip re-charging balance/SMS quota and strip billing metadata so the replay cannot settle or refund.",
                        "schema": { "type": "boolean", "default": false }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "DLQ entry replayed.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/DlqReplayResponse" }
                            }
                        }
                    },
                    "401": admin_error_response("Unauthorized Admin Bearer token"),
                    "402": admin_error_response("Insufficient balance or submit_sm_count quota to re-charge DLQ replay"),
                    "404": admin_error_response("DLQ entry not found")
                }
            }
        },
        "/admin/groups": {
            "get": {
                "operationId": "adminListGroups",
                "summary": "List all groups",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "responses": {
                    "200": {
                        "description": "Array of groups.",
                        "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/Group" } } } }
                    },
                    "401": admin_error_response("Unauthorized Admin Bearer token")
                }
            },
            "post": {
                "operationId": "adminUpsertGroup",
                "summary": "Create or update a group",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Group" } } }
                },
                "responses": {
                    "200": {
                        "description": "Upserted group.",
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Group" } } }
                    },
                    "400": admin_error_response("Invalid group ID"),
                    "401": admin_error_response("Unauthorized Admin Bearer token")
                }
            }
        },
        "/admin/groups/{gid}": {
            "delete": {
                "operationId": "adminDeleteGroup",
                "summary": "Delete a group",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "gid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Group deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "401": admin_error_response("Unauthorized Admin Bearer token"),
                    "404": admin_error_response("Group not found")
                }
            }
        },
        "/admin/groups/{gid}/enable": {
            "post": {
                "operationId": "adminEnableGroup",
                "summary": "Enable a group",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "gid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Group enabled.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Group" } } } },
                    "404": admin_error_response("Group not found")
                }
            }
        },
        "/admin/groups/{gid}/disable": {
            "post": {
                "operationId": "adminDisableGroup",
                "summary": "Disable a group",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "gid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Group disabled.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Group" } } } },
                    "404": admin_error_response("Group not found")
                }
            }
        },
        "/admin/users": {
            "get": {
                "operationId": "adminListUsers",
                "summary": "List all users (redacted)",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [
                    { "name": "gid", "in": "query", "required": false, "description": "Optional group ID filter.", "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": {
                        "description": "Array of redacted users.",
                        "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/User" } } } }
                    },
                    "401": admin_error_response("Unauthorized Admin Bearer token")
                }
            },
            "post": {
                "operationId": "adminUpsertUser",
                "summary": "Create or replace a user",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/UserUpsertRequest" } } }
                },
                "responses": {
                    "200": { "description": "Upserted user.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/User" } } } },
                    "400": admin_error_response("Invalid user payload")
                }
            }
        },
        "/admin/users/{uid}": {
            "get": {
                "operationId": "adminGetUser",
                "summary": "Get a user by UID (redacted)",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Redacted user record.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/User" } } } },
                    "404": admin_error_response("User not found")
                }
            },
            "patch": {
                "operationId": "adminPatchUser",
                "summary": "Partially update a user",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "type": "object" } } }
                },
                "responses": {
                    "200": { "description": "Updated user record.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/User" } } } },
                    "404": admin_error_response("User not found")
                }
            },
            "delete": {
                "operationId": "adminDeleteUser",
                "summary": "Delete a user",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "User deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("User not found")
                }
            }
        },
        "/admin/users/{uid}/enable": {
            "post": {
                "operationId": "adminEnableUser",
                "summary": "Enable a user",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "User enabled.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/User" } } } },
                    "404": admin_error_response("User not found")
                }
            }
        },
        "/admin/users/{uid}/disable": {
            "post": {
                "operationId": "adminDisableUser",
                "summary": "Disable a user and kick active SMPP sessions",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "User disabled.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/User" } } } },
                    "404": admin_error_response("User not found")
                }
            }
        },
        "/admin/users/{uid}/unbind": {
            "post": {
                "operationId": "adminUnbindUser",
                "summary": "Disconnect active SMPP Server sessions for a user",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Unbind result.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("User not found")
                }
            }
        },
        "/admin/users/{uid}/ban": {
            "post": {
                "operationId": "adminBanUser",
                "summary": "Ban a user and disconnect active SMPP Server sessions",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "User banned.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("User not found")
                }
            }
        },
        "/admin/users/{uid}/quotas": {
            "post": {
                "operationId": "adminUpdateUserQuotas",
                "summary": "Adjust or set user balance, SMS count, and throughput quotas",
                "tags": ["Admin Users & Groups"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/UserQuotasUpdate" } } }
                },
                "responses": {
                    "200": { "description": "Updated live quotas.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "400": admin_error_response("Invalid quota mutation"),
                    "404": admin_error_response("User not found")
                }
            }
        },
        "/admin/connectors/smpp": {
            "get": {
                "operationId": "adminListSmppConnectors",
                "summary": "List upstream SMPP client connectors (redacted)",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "responses": {
                    "200": { "description": "Array of SMPP connectors.", "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/SmppConnector" } } } } }
                }
            },
            "post": {
                "operationId": "adminUpsertSmppConnector",
                "summary": "Create or replace an upstream SMPP client connector",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SmppConnector" } } }
                },
                "responses": {
                    "200": { "description": "Upserted SMPP connector.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SmppConnector" } } } },
                    "400": admin_error_response("Invalid SMPP connector config")
                }
            }
        },
        "/admin/connectors/smpp/{cid}": {
            "get": {
                "operationId": "adminGetSmppConnector",
                "summary": "Get an upstream SMPP connector by CID",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Redacted SMPP connector.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SmppConnector" } } } },
                    "404": admin_error_response("Connector not found")
                }
            },
            "put": {
                "operationId": "adminPutSmppConnector",
                "summary": "Replace an upstream SMPP connector",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SmppConnector" } } }
                },
                "responses": {
                    "200": { "description": "Updated SMPP connector.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SmppConnector" } } } }
                }
            },
            "patch": {
                "operationId": "adminPatchSmppConnector",
                "summary": "Partially update an upstream SMPP connector",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "type": "object" } } }
                },
                "responses": {
                    "200": { "description": "Updated SMPP connector.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SmppConnector" } } } },
                    "404": admin_error_response("Connector not found")
                }
            },
            "delete": {
                "operationId": "adminDeleteSmppConnector",
                "summary": "Delete an upstream SMPP connector",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Connector deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("Connector not found")
                }
            }
        },
        "/admin/connectors/smpp/{cid}/start": {
            "post": {
                "operationId": "adminStartSmppConnector",
                "summary": "Enable and start an upstream SMPP connector",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Connector started.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SmppConnector" } } } },
                    "404": admin_error_response("Connector not found")
                }
            }
        },
        "/admin/connectors/smpp/{cid}/stop": {
            "post": {
                "operationId": "adminStopSmppConnector",
                "summary": "Disable and stop an upstream SMPP connector",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Connector stopped.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SmppConnector" } } } },
                    "404": admin_error_response("Connector not found")
                }
            }
        },
        "/admin/connectors/http": {
            "get": {
                "operationId": "adminListHttpConnectors",
                "summary": "List outbound MO HTTP connectors",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "responses": {
                    "200": { "description": "Array of HTTP connectors.", "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/HttpConnector" } } } } }
                }
            },
            "post": {
                "operationId": "adminUpsertHttpConnector",
                "summary": "Create or update an outbound MO HTTP connector",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/HttpConnector" } } }
                },
                "responses": {
                    "200": { "description": "Upserted HTTP connector.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/HttpConnector" } } } }
                }
            }
        },
        "/admin/connectors/http/{cid}": {
            "get": {
                "operationId": "adminGetHttpConnector",
                "summary": "Get an outbound HTTP connector by CID",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "HTTP connector.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/HttpConnector" } } } },
                    "404": admin_error_response("Connector not found")
                }
            },
            "delete": {
                "operationId": "adminDeleteHttpConnector",
                "summary": "Delete an outbound HTTP connector",
                "tags": ["Admin Connectors"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Connector deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("Connector not found")
                }
            }
        }
    })
}

fn build_admin_routing_and_obs_paths() -> Value {
    json!({
        "/admin/filters": {
            "get": {
                "operationId": "adminListFilters",
                "summary": "List routing/interceptor filters",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "responses": {
                    "200": { "description": "Array of filters.", "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/FilterRecord" } } } } }
                }
            },
            "post": {
                "operationId": "adminUpsertFilter",
                "summary": "Create or update a filter",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FilterRecord" } } }
                },
                "responses": {
                    "200": { "description": "Upserted filter.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FilterRecord" } } } }
                }
            }
        },
        "/admin/filters/{fid}": {
            "get": {
                "operationId": "adminGetFilter",
                "summary": "Get a filter by FID",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "parameters": [{ "name": "fid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Filter record.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FilterRecord" } } } },
                    "404": admin_error_response("Filter not found")
                }
            },
            "delete": {
                "operationId": "adminDeleteFilter",
                "summary": "Delete a filter",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "parameters": [{ "name": "fid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Filter deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("Filter not found")
                }
            }
        },
        "/admin/routes/mt": {
            "get": {
                "operationId": "adminListMtRoutes",
                "summary": "List MT routes",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "responses": { "200": { "description": "Array of MT routes.", "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/RouteRecord" } } } } } }
            },
            "post": {
                "operationId": "adminUpsertMtRoute",
                "summary": "Create or update an MT route",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RouteRecord" } } } },
                "responses": { "200": { "description": "Upserted MT route.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RouteRecord" } } } } }
            },
            "delete": {
                "operationId": "adminFlushMtRoutes",
                "summary": "Flush all MT routes",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "responses": { "200": { "description": "MT routes flushed.", "content": { "application/json": { "schema": { "type": "object" } } } } }
            }
        },
        "/admin/routes/mt/{order}": {
            "get": {
                "operationId": "adminGetMtRoute",
                "summary": "Get an MT route by order",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "parameters": [{ "name": "order", "in": "path", "required": true, "schema": { "type": "integer" } }],
                "responses": {
                    "200": { "description": "MT route.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MtRoute" } } } },
                    "404": admin_error_response("Route not found")
                }
            },
            "delete": {
                "operationId": "adminDeleteMtRoute",
                "summary": "Delete an MT route by order",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "parameters": [{ "name": "order", "in": "path", "required": true, "schema": { "type": "integer" } }],
                "responses": {
                    "200": { "description": "Route deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("Route not found")
                }
            }
        },
        "/admin/routes/mo": {
            "get": {
                "operationId": "adminListMoRoutes",
                "summary": "List MO routes",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "responses": { "200": { "description": "Array of MO routes.", "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/MoRoute" } } } } } }
            },
            "post": {
                "operationId": "adminUpsertMoRoute",
                "summary": "Create or update an MO route",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MoRoute" } } } },
                "responses": { "200": { "description": "Upserted MO route.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MoRoute" } } } } }
            },
            "delete": {
                "operationId": "adminFlushMoRoutes",
                "summary": "Flush all MO routes",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "responses": { "200": { "description": "MO routes flushed.", "content": { "application/json": { "schema": { "type": "object" } } } } }
            }
        },
        "/admin/routes/mo/{order}": {
            "get": {
                "operationId": "adminGetMoRoute",
                "summary": "Get an MO route by order",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "parameters": [{ "name": "order", "in": "path", "required": true, "schema": { "type": "integer" } }],
                "responses": {
                    "200": { "description": "MO route.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/MoRoute" } } } },
                    "404": admin_error_response("Route not found")
                }
            },
            "delete": {
                "operationId": "adminDeleteMoRoute",
                "summary": "Delete an MO route by order",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "parameters": [{ "name": "order", "in": "path", "required": true, "schema": { "type": "integer" } }],
                "responses": {
                    "200": { "description": "Route deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("Route not found")
                }
            }
        },
        "/admin/routes/test": {
            "post": {
                "operationId": "adminTestRoute",
                "summary": "Dry-run MT or MO route matching",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RouteTestRequest" } } }
                },
                "responses": {
                    "200": { "description": "Dry-run routing decision.", "content": { "application/json": { "schema": { "type": "object" } } } }
                }
            }
        },
        "/admin/interceptors/mt": {
            "get": {
                "operationId": "adminListMtInterceptors",
                "summary": "List MT webhook interceptors",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "responses": { "200": { "description": "Array of MT interceptors.", "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/InterceptorRecord" } } } } } }
            },
            "post": {
                "operationId": "adminUpsertMtInterceptor",
                "summary": "Create or update an MT webhook interceptor",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/InterceptorRecord" } } } },
                "responses": { "200": { "description": "Upserted MT interceptor.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/InterceptorRecord" } } } } }
            }
        },
        "/admin/interceptors/mt/{order}": {
            "delete": {
                "operationId": "adminDeleteMtInterceptor",
                "summary": "Delete an MT webhook interceptor",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "parameters": [{ "name": "order", "in": "path", "required": true, "schema": { "type": "integer" } }],
                "responses": {
                    "200": { "description": "Interceptor deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("Interceptor not found")
                }
            }
        },
        "/admin/interceptors/mo": {
            "get": {
                "operationId": "adminListMoInterceptors",
                "summary": "List MO webhook interceptors",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "responses": { "200": { "description": "Array of MO interceptors.", "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/InterceptorRecord" } } } } } }
            },
            "post": {
                "operationId": "adminUpsertMoInterceptor",
                "summary": "Create or update an MO webhook interceptor",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/InterceptorRecord" } } } },
                "responses": { "200": { "description": "Upserted MO interceptor.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/InterceptorRecord" } } } } }
            }
        },
        "/admin/interceptors/mo/{order}": {
            "delete": {
                "operationId": "adminDeleteMoInterceptor",
                "summary": "Delete an MO webhook interceptor",
                "tags": ["Admin Routing & Interceptors"],
                "security": admin_security(),
                "parameters": [{ "name": "order", "in": "path", "required": true, "schema": { "type": "integer" } }],
                "responses": {
                    "200": { "description": "Interceptor deleted.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("Interceptor not found")
                }
            }
        },
        "/admin/audit": {
            "get": {
                "operationId": "adminListAuditEvents",
                "summary": "Query recent admin audit events",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "parameters": [
                    { "name": "limit", "in": "query", "required": false, "description": "Maximum number of recent audit events to return (default 100).", "schema": { "type": "integer", "minimum": 1, "default": 100 } }
                ],
                "responses": {
                    "200": { "description": "Array of audit events.", "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/AuditEvent" } } } } }
                }
            }
        },
        "/admin/logs": {
            "get": {
                "operationId": "adminListLogs",
                "summary": "Query paginated CDR message logs",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "parameters": [
                    { "name": "uid", "in": "query", "schema": { "type": "string" } },
                    { "name": "gid", "in": "query", "schema": { "type": "string" } },
                    { "name": "cid", "in": "query", "schema": { "type": "string" } },
                    { "name": "status", "in": "query", "schema": { "type": "string" } },
                    { "name": "destination_addr", "in": "query", "schema": { "type": "string" } },
                    { "name": "client_ref", "in": "query", "schema": { "type": "string" } },
                    { "name": "from", "in": "query", "schema": { "type": "string" } },
                    { "name": "to", "in": "query", "schema": { "type": "string" } },
                    { "name": "limit", "in": "query", "schema": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 } },
                    { "name": "offset", "in": "query", "schema": { "type": "integer", "minimum": 0, "default": 0 } }
                ],
                "responses": {
                    "200": { "description": "Paginated CDR submit logs.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/LogsResponse" } } } }
                }
            }
        },
        "/admin/analytics/summary": {
            "get": {
                "operationId": "adminAnalyticsSummary",
                "summary": "Get aggregated CDR delivery and billing summary",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "parameters": [
                    { "name": "gid", "in": "query", "schema": { "type": "string" } },
                    { "name": "uid", "in": "query", "schema": { "type": "string" } },
                    { "name": "client_ref", "in": "query", "schema": { "type": "string" } },
                    { "name": "from", "in": "query", "schema": { "type": "string" } },
                    { "name": "to", "in": "query", "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": { "description": "Aggregated CDR summary.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AnalyticsSummaryResponse" } } } }
                }
            }
        },
        "/admin/analytics/daily": {
            "get": {
                "operationId": "adminAnalyticsDaily",
                "summary": "Get daily CDR delivery and billing time series",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "parameters": [
                    { "name": "gid", "in": "query", "schema": { "type": "string" } },
                    { "name": "uid", "in": "query", "schema": { "type": "string" } },
                    { "name": "client_ref", "in": "query", "schema": { "type": "string" } },
                    { "name": "from", "in": "query", "schema": { "type": "string" } },
                    { "name": "to", "in": "query", "schema": { "type": "string" } }
                ],
                "responses": {
                    "200": { "description": "Daily CDR breakdown.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AnalyticsDailyResponse" } } } }
                }
            }
        },
        "/admin/cluster": {
            "get": {
                "operationId": "adminGetClusterInfo",
                "summary": "Get cluster node mode, snapshot version, and owned connector lease slots",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "responses": {
                    "200": { "description": "Cluster topology and lease status.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ClusterInfoResponse" } } } }
                }
            }
        },
        "/admin/stats": {
            "get": {
                "operationId": "adminGetStats",
                "summary": "Get live HTTP, SMPP Server, and SMPP Connector statistics",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "responses": {
                    "200": { "description": "Combined gateway statistics snapshot.", "content": { "application/json": { "schema": { "type": "object" } } } }
                }
            }
        },
        "/admin/stats/users": {
            "get": {
                "operationId": "adminGetUsersStats",
                "summary": "Get live quotas and SMPP stats for all users",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "responses": {
                    "200": { "description": "Array of user statistics.", "content": { "application/json": { "schema": { "type": "array", "items": { "type": "object" } } } } }
                }
            }
        },
        "/admin/stats/users/{uid}": {
            "get": {
                "operationId": "adminGetUserStats",
                "summary": "Get live quotas and SMPP stats for a single user",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "parameters": [{ "name": "uid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "User statistics.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("User not found")
                }
            }
        },
        "/admin/stats/connectors/{cid}": {
            "get": {
                "operationId": "adminGetConnectorStats",
                "summary": "Get live bind and PDU stats for an upstream SMPP connector",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "parameters": [{ "name": "cid", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "Connector statistics.", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "404": admin_error_response("Connector not found")
                }
            }
        },
        "/admin/stats/smpps": {
            "get": {
                "operationId": "adminGetSmppsStats",
                "summary": "Get live SMPP Server statistics",
                "tags": ["Admin Observability"],
                "security": admin_security(),
                "responses": {
                    "200": { "description": "SMPP Server statistics.", "content": { "application/json": { "schema": { "type": "object" } } } }
                }
            }
        }
    })
}

fn build_schemas() -> Value {
    let mut schemas = serde_json::Map::new();
    insert_paths(&mut schemas, build_v2_schemas());
    insert_paths(&mut schemas, build_admin_schemas());
    Value::Object(schemas)
}

fn build_v2_schemas() -> Value {
    json!({
        "ProblemDetails": {
            "type": "object",
            "description": "RFC 9457 Problem Details error object returned with Content-Type: application/problem+json.",
            "required": ["type", "title", "status", "code", "detail"],
            "properties": {
                "type": {
                    "type": "string",
                    "format": "uri",
                    "example": "https://smsg-rs.dev/errors/unauthorized"
                },
                "title": {
                    "type": "string",
                    "example": "Unauthorized"
                },
                "status": {
                    "type": "integer",
                    "minimum": 400,
                    "maximum": 599,
                    "example": 401
                },
                "code": {
                    "type": "string",
                    "enum": [
                        "UNAUTHORIZED",
                        "FORBIDDEN",
                        "INVALID_REQUEST",
                        "INSUFFICIENT_BALANCE",
                        "RATE_LIMITED",
                        "NO_ROUTE",
                        "CONNECTOR_UNAVAILABLE",
                        "NOT_FOUND",
                        "INTERCEPTOR_REJECTED",
                        "INTERNAL_ERROR",
                        "SERVICE_UNAVAILABLE"
                    ]
                },
                "detail": {
                    "type": "string"
                },
                "smpp_status": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Optional canonical SMPP v3.4/v5.0 command_status code associated with the error."
                }
            }
        },
        "SendMessageRequest": {
            "type": "object",
            "required": ["to"],
            "properties": {
                "to": { "type": "string", "description": "Destination MSISDN / address." },
                "from": { "type": "string", "description": "Optional originator / sender ID." },
                "content": { "type": "string", "description": "UTF-8 text body (mutually exclusive with hex_content)." },
                "hex_content": { "type": "string", "description": "Hex-encoded binary payload (mutually exclusive with content)." },
                "coding": { "type": "integer", "minimum": 0, "maximum": 255, "description": "SMPP data_coding value." },
                "priority": { "type": "integer", "minimum": 0, "maximum": 3, "description": "SMPP priority_flag (0..=3)." },
                "validity_period": { "type": "string", "description": "SMPP validity_period string." },
                "sdt": { "type": "string", "description": "SMPP schedule_delivery_time string." },
                "dlr": { "type": "boolean", "description": "Request delivery receipt callbacks." },
                "dlr_url": { "type": "string", "format": "uri", "description": "Webhook URL for HTTP DLR callbacks." },
                "dlr_level": { "type": "integer", "enum": [1, 2, 3], "description": "1 = SMSC only, 2 = terminal only, 3 = both." },
                "dlr_method": { "type": "string", "enum": ["GET", "POST"], "description": "HTTP method for DLR callback delivery." },
                "tags": {
                    "oneOf": [
                        { "type": "array", "items": { "type": "string" } },
                        { "type": "string" }
                    ],
                    "description": "Optional routing/filter tags."
                },
                "custom_tlvs": {
                    "description": "Optional custom SMPP TLVs as object {\"0x1401:OctetString\": \"val\"} or tuple array [[0x1401, \"OctetString\", \"val\"]].",
                    "oneOf": [
                        { "type": "object" },
                        { "type": "array", "items": { "type": "array" } }
                    ]
                },
                "client_ref": { "type": "string", "description": "Optional caller correlation / campaign reference ID." },
                "idempotency_key": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Optional idempotency key (must not conflict with the Idempotency-Key HTTP header if both are provided)."
                }
            }
        },
        "SendMessageResponse": {
            "type": "object",
            "required": ["id", "parts", "unit_rate_micros", "status", "idempotency_replayed"],
            "properties": {
                "id": { "type": "string", "description": "Gateway message ID (UUIDv7 or custom interceptor ID)." },
                "parts": { "type": "integer", "minimum": 1, "description": "Number of SMS segments." },
                "unit_rate_micros": { "type": "integer", "format": "int64", "description": "Per-segment unit rate in micro-units (1e-6 currency units)." },
                "status": { "type": "string", "enum": ["accepted"] },
                "client_ref": { "type": "string", "description": "Echoed caller correlation reference if provided." },
                "idempotency_replayed": { "type": "boolean", "description": "True when replayed from the idempotency deduplication cache." }
            }
        },
        "BatchSendRequest": {
            "oneOf": [
                {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/SendMessageRequest" }
                },
                {
                    "type": "object",
                    "required": ["messages"],
                    "properties": {
                        "messages": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/SendMessageRequest" }
                        }
                    }
                }
            ]
        },
        "BatchItemAccepted": {
            "type": "object",
            "required": ["id", "parts", "unit_rate_micros", "status", "idempotency_replayed"],
            "properties": {
                "id": { "type": "string" },
                "parts": { "type": "integer", "minimum": 1 },
                "unit_rate_micros": { "type": "integer", "format": "int64" },
                "status": { "type": "string", "enum": ["accepted"] },
                "client_ref": { "type": "string" },
                "idempotency_replayed": { "type": "boolean" }
            }
        },
        "BatchItemError": {
            "type": "object",
            "required": ["status", "code", "error", "detail"],
            "properties": {
                "status": { "type": "integer", "minimum": 400, "maximum": 599 },
                "code": { "type": "string" },
                "error": { "type": "string" },
                "detail": { "type": "string" },
                "smpp_status": { "type": "integer", "minimum": 0 }
            }
        },
        "BatchSendResponse": {
            "type": "object",
            "required": ["accepted", "failed", "results"],
            "properties": {
                "accepted": { "type": "integer", "minimum": 0 },
                "failed": { "type": "integer", "minimum": 0 },
                "results": {
                    "type": "array",
                    "items": {
                        "oneOf": [
                            { "$ref": "#/components/schemas/BatchItemAccepted" },
                            { "$ref": "#/components/schemas/BatchItemError" }
                        ]
                    }
                }
            }
        },
        "MessageStatusResponse": {
            "type": "object",
            "required": ["msg_id", "source_addr", "dest_addr", "parts", "status", "unit_rate_micros", "total_charge_micros", "created_at"],
            "properties": {
                "msg_id": { "type": "string", "format": "uuid" },
                "client_ref": { "type": "string" },
                "uid": { "type": "string" },
                "source_addr": { "type": "string" },
                "dest_addr": { "type": "string" },
                "parts": { "type": "integer", "minimum": 1 },
                "status": { "type": "string", "description": "Latest lifecycle or carrier DLR status (e.g. ESME_ROK, DELIVRD, UNDELIV)." },
                "smpp_status": { "type": "string" },
                "connector_id": { "type": "string" },
                "smsc_msg_id": { "type": "string" },
                "unit_rate_micros": { "type": "integer", "format": "int64" },
                "total_charge_micros": { "type": "integer", "format": "int64" },
                "created_at": { "type": "string", "format": "date-time" },
                "dlr_status": { "type": "string" },
                "dlr_err": { "type": "string" },
                "dlr_received_at": { "type": "string", "format": "date-time" }
            }
        },
        "BalanceResponse": {
            "type": "object",
            "required": ["balance_micros", "balance", "sms_count"],
            "properties": {
                "balance_micros": { "type": ["integer", "null"], "format": "int64", "description": "Remaining monetary balance in micro-units, or null if unlimited." },
                "balance": { "type": ["number", "null"], "format": "double", "description": "Remaining monetary balance in whole currency units, or null if unlimited." },
                "sms_count": { "type": ["integer", "null"], "minimum": 0, "description": "Remaining SMS count quota, or null if unlimited." }
            }
        },
        "RateCheckRequest": {
            "type": "object",
            "required": ["to"],
            "properties": {
                "to": { "type": "string" },
                "from": { "type": "string" },
                "content": { "type": "string" },
                "hex_content": { "type": "string" },
                "coding": { "type": "integer", "minimum": 0, "maximum": 255 },
                "priority": { "type": "integer", "minimum": 0, "maximum": 3 },
                "validity_period": { "type": "string" },
                "tags": {
                    "oneOf": [
                        { "type": "array", "items": { "type": "string" } },
                        { "type": "string" }
                    ]
                }
            }
        },
        "RateCheckResponse": {
            "type": "object",
            "required": ["unit_rate_micros", "unit_rate", "parts"],
            "properties": {
                "unit_rate_micros": { "type": "integer", "format": "int64" },
                "unit_rate": { "type": "number", "format": "double" },
                "parts": { "type": "integer", "minimum": 1 }
            }
        },
        "ReadyzResponse": {
            "type": "object",
            "required": ["status"],
            "properties": {
                "status": { "type": "string", "enum": ["ok", "not_ready"] },
                "error": { "type": "string" }
            }
        }
    })
}

fn build_admin_schemas() -> Value {
    json!({
        "AdminErrorResponse": {
            "type": "object",
            "required": ["error"],
            "properties": {
                "error": { "type": "string" }
            }
        },
        "ApiKeyRecord": {
            "type": "object",
            "description": "Redacted API key metadata record (never includes key_hash or plaintext secret).",
            "required": ["key_id", "key_prefix", "uid", "name", "scopes", "created_at"],
            "properties": {
                "key_id": { "type": "string" },
                "key_prefix": { "type": "string", "example": "smsg_live_0123456789ab" },
                "uid": { "type": "string" },
                "name": { "type": "string" },
                "scopes": { "type": "array", "items": { "type": "string" } },
                "created_at": { "type": "integer", "format": "int64" },
                "expires_at": { "type": "integer", "format": "int64" },
                "revoked_at": { "type": "integer", "format": "int64" },
                "last_used_at": { "type": "integer", "format": "int64" }
            }
        },
        "CreateApiKeyRequest": {
            "type": "object",
            "required": ["uid", "name"],
            "properties": {
                "uid": { "type": "string", "description": "Existing gateway user UID." },
                "name": { "type": "string", "minLength": 1, "maxLength": 128 },
                "scopes": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional scope allowlist (e.g. ['messages:write', 'messages:read', 'balance:read', 'rate:read']). Empty allows all scopes."
                },
                "expires_at": { "type": "integer", "format": "int64", "description": "Optional Unix timestamp (seconds) when the key expires." }
            }
        },
        "CreateApiKeyResponse": {
            "type": "object",
            "required": ["key", "token"],
            "properties": {
                "key": { "$ref": "#/components/schemas/ApiKeyRecord" },
                "token": { "type": "string", "description": "One-time plaintext Bearer API key (smsg_live_<prefix>_<secret>). Store securely; it cannot be retrieved again." }
            }
        },
        "RevokeApiKeyResponse": {
            "type": "object",
            "required": ["revoked", "key_id"],
            "properties": {
                "revoked": { "type": "boolean" },
                "key_id": { "type": "string" }
            }
        },
        "TlsListenerReloadResult": {
            "type": "object",
            "required": ["name", "reloaded"],
            "properties": {
                "name": { "type": "string" },
                "reloaded": { "type": "boolean" },
                "error": { "type": "string" }
            }
        },
        "TlsReloadSummary": {
            "type": "object",
            "required": ["total", "reloaded", "failed", "listeners"],
            "properties": {
                "total": { "type": "integer", "minimum": 0 },
                "reloaded": { "type": "integer", "minimum": 0 },
                "failed": { "type": "integer", "minimum": 0 },
                "listeners": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/TlsListenerReloadResult" }
                }
            }
        },
        "DlqEntry": {
            "type": "object",
            "required": ["id", "cid", "reason", "dead_lettered_at"],
            "properties": {
                "id": { "type": "string" },
                "cid": { "type": "string" },
                "parent_msg_id": { "type": "string", "format": "uuid" },
                "part_no": { "type": "integer", "minimum": 1 },
                "total_parts": { "type": "integer", "minimum": 1 },
                "destination_addr": { "type": "string" },
                "reason": { "type": "string" },
                "attempts": { "type": "integer", "minimum": 0 },
                "dead_lettered_at": { "type": "string", "format": "date-time" }
            }
        },
        "DlqReplayResponse": {
            "type": "object",
            "required": ["replayed", "id", "complimentary"],
            "properties": {
                "replayed": { "type": "boolean" },
                "id": { "type": "string" },
                "complimentary": { "type": "boolean" }
            }
        },
        "DlqPurgeResponse": {
            "type": "object",
            "required": ["purged"],
            "properties": {
                "purged": { "type": "integer", "minimum": 0 },
                "cid": { "type": ["string", "null"] }
            }
        },
        "Group": {
            "type": "object",
            "required": ["gid", "enabled"],
            "properties": {
                "gid": { "type": "string" },
                "enabled": { "type": "boolean" }
            }
        },
        "User": {
            "type": "object",
            "required": ["uid", "gid", "username", "enabled"],
            "properties": {
                "uid": { "type": "string" },
                "gid": { "type": "string" },
                "username": { "type": "string" },
                "enabled": { "type": "boolean" }
            }
        },
        "UserUpsertRequest": {
            "type": "object",
            "required": ["uid", "gid", "username", "password"],
            "properties": {
                "uid": { "type": "string" },
                "gid": { "type": "string" },
                "username": { "type": "string" },
                "password": { "type": "string", "description": "Plaintext password (hashed server-side with Argon2id) or pre-hashed PHC string." },
                "enabled": { "type": "boolean", "default": true }
            }
        },
        "QuotaOp": {
            "description": "Externally-tagged quota mutation operation (monetary amounts are signed int64 micros).",
            "oneOf": [
                { "type": "object", "required": ["SetBalance"], "properties": { "SetBalance": { "type": ["integer", "null"], "format": "int64" } }, "additionalProperties": false },
                { "type": "object", "required": ["AdjustBalance"], "properties": { "AdjustBalance": { "type": "integer", "format": "int64" } }, "additionalProperties": false },
                { "type": "object", "required": ["SetSmsCount"], "properties": { "SetSmsCount": { "type": ["integer", "null"], "minimum": 0 } }, "additionalProperties": false },
                { "type": "object", "required": ["AdjustSmsCount"], "properties": { "AdjustSmsCount": { "type": "integer", "format": "int64" } }, "additionalProperties": false },
                { "type": "object", "required": ["SetEarlyPercent"], "properties": { "SetEarlyPercent": { "type": ["integer", "null"], "minimum": 0, "maximum": 100 } }, "additionalProperties": false },
                { "type": "object", "required": ["SetHttpThroughput"], "properties": { "SetHttpThroughput": { "type": ["number", "null"] } }, "additionalProperties": false },
                { "type": "object", "required": ["SetSmppsThroughput"], "properties": { "SetSmppsThroughput": { "type": ["number", "null"] } }, "additionalProperties": false }
            ]
        },
        "UserQuotasUpdate": {
            "description": "Single QuotaOp or array of QuotaOp mutations applied atomically.",
            "oneOf": [
                { "$ref": "#/components/schemas/QuotaOp" },
                { "type": "array", "items": { "$ref": "#/components/schemas/QuotaOp" } }
            ]
        },
        "SmppConnector": {
            "type": "object",
            "required": ["cid", "host", "port"],
            "properties": {
                "cid": { "type": "string" },
                "host": { "type": "string" },
                "port": { "type": "integer" },
                "enabled": { "type": "boolean" }
            }
        },
        "HttpConnector": {
            "type": "object",
            "required": ["cid", "base_url", "method"],
            "properties": {
                "cid": { "type": "string" },
                "base_url": { "type": "string", "format": "uri" },
                "method": { "type": "string", "enum": ["GET", "POST"] }
            }
        },
        "FilterRecord": {
            "type": "object",
            "required": ["fid", "filter"],
            "properties": {
                "fid": { "type": "string" },
                "filter": { "type": "object", "description": "Tagged FilterDef object (e.g. {\"DestinationAddr\": \"^62\"})." }
            }
        },
        "MtRoute": {
            "type": "object",
            "required": ["order", "kind"],
            "properties": {
                "order": { "type": "integer" },
                "kind": { "type": "object", "description": "Externally-tagged MtRouteKind object (e.g. {\"Static\": {\"cid\": \"smpp-1\"}})." },
                "filters": { "type": "array", "items": { "type": "string" }, "default": [] },
                "rate": { "type": "integer", "format": "int64", "description": "Per-segment unit rate in signed int64 micros (1_000_000 = 1.000000)." }
            }
        },
        "MoRoute": {
            "type": "object",
            "required": ["order", "kind"],
            "properties": {
                "order": { "type": "integer" },
                "kind": { "type": "object", "description": "Externally-tagged MoRouteKind object (e.g. {\"Static\": {\"cid\": \"http-mo\"}})." },
                "filters": { "type": "array", "items": { "type": "string" }, "default": [] }
            }
        },
        "RouteRecord": {
            "$ref": "#/components/schemas/MtRoute"
        },
        "RouteTestRequest": {
            "type": "object",
            "properties": {
                "direction": { "type": "string", "enum": ["mt", "mo"], "default": "mt" },
                "username": { "type": "string" },
                "uid": { "type": "string" },
                "gid": { "type": "string" },
                "cid": { "type": "string" },
                "source_addr": { "type": "string" },
                "destination_addr": { "type": "string" },
                "content": { "type": "string" },
                "data_coding": { "type": "integer" },
                "tags": { "type": "array", "items": { "type": "string" } }
            }
        },
        "InterceptorRecord": {
            "type": "object",
            "required": ["order", "url"],
            "properties": {
                "order": { "type": "integer" },
                "url": { "type": "string", "format": "uri" },
                "timeout_ms": { "type": "integer" },
                "fail_open": { "type": "boolean" }
            }
        },
        "AuditEvent": {
            "type": "object",
            "required": ["ts", "event", "actor", "resource_type", "resource_id", "outcome"],
            "properties": {
                "ts": { "type": "string", "format": "date-time" },
                "event": { "type": "string" },
                "actor": { "type": "string" },
                "source_ip": { "type": ["string", "null"] },
                "resource_type": { "type": "string" },
                "resource_id": { "type": "string" },
                "outcome": { "type": "string" },
                "detail": { "type": ["string", "null"] }
            }
        },
        "LogsResponse": {
            "type": "object",
            "required": ["store_enabled", "total", "limit", "offset", "items"],
            "properties": {
                "store_enabled": { "type": "boolean" },
                "total": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1 },
                "offset": { "type": "integer", "minimum": 0 },
                "items": { "type": "array", "items": { "type": "object" } }
            }
        },
        "AnalyticsSummaryResponse": {
            "type": "object",
            "required": ["store_enabled", "total_messages", "delivered", "sent", "failed", "total_charge_micros", "total_charge"],
            "properties": {
                "store_enabled": { "type": "boolean" },
                "total_messages": { "type": "integer", "minimum": 0 },
                "delivered": { "type": "integer", "minimum": 0 },
                "sent": { "type": "integer", "minimum": 0 },
                "failed": { "type": "integer", "minimum": 0 },
                "total_charge_micros": { "type": "integer", "format": "int64" },
                "total_charge": { "type": "number", "format": "double" }
            }
        },
        "AnalyticsDailyResponse": {
            "type": "object",
            "required": ["store_enabled", "days"],
            "properties": {
                "store_enabled": { "type": "boolean" },
                "days": { "type": "array", "items": { "type": "object" } }
            }
        },
        "ClusterInfoResponse": {
            "type": "object",
            "required": ["mode", "node_id", "snapshot_version", "owned_slots"],
            "properties": {
                "mode": { "type": "string", "enum": ["standalone", "cluster"] },
                "node_id": { "type": "string" },
                "snapshot_version": { "type": "integer", "minimum": 0 },
                "owned_slots": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["cid", "slot"],
                        "properties": {
                            "cid": { "type": "string" },
                            "slot": { "type": "integer" }
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_refs(val: &Value, refs: &mut Vec<String>) {
        match val {
            Value::Object(map) => {
                if let Some(Value::String(r)) = map.get("$ref") {
                    refs.push(r.clone());
                }
                for v in map.values() {
                    collect_refs(v, refs);
                }
            }
            Value::Array(arr) => {
                for v in arr {
                    collect_refs(v, refs);
                }
            }
            _ => {}
        }
    }

    fn resolve_json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
        let path = pointer.strip_prefix("#/")?;
        let mut cur = root;
        for segment in path.split('/') {
            let unescaped = segment.replace("~1", "/").replace("~0", "~");
            cur = cur.get(&unescaped)?;
        }
        Some(cur)
    }

    #[test]
    fn openapi_spec_is_valid_3_1_and_all_refs_resolve() {
        let doc = openapi_spec_value();
        assert_eq!(doc["openapi"], "3.1.0");
        assert!(doc["info"]["title"].as_str().is_some_and(|s| !s.is_empty()));

        // Verify all required /v2 and key /admin paths exist.
        let paths = doc["paths"].as_object().expect("paths object");
        for required_path in [
            "/v2/messages",
            "/v2/messages:batch",
            "/v2/messages/{id}",
            "/v2/balance",
            "/v2/rate",
            "/openapi.json",
            "/v2/openapi.json",
            "/admin/api-keys",
            "/admin/api-keys/{id}",
            "/admin/tls/reload",
            "/admin/dlq",
            "/admin/dlq/{id}/replay",
            "/readyz",
        ] {
            assert!(
                paths.contains_key(required_path),
                "missing OpenAPI path {required_path}"
            );
        }

        // Verify security schemes & ProblemDetails + Idempotency-Key.
        let schemes = doc["components"]["securitySchemes"]
            .as_object()
            .expect("securitySchemes");
        assert!(schemes.contains_key("BearerApiKey"));
        assert!(schemes.contains_key("BasicAuth"));
        assert!(schemes.contains_key("AdminBearerAuth"));
        assert!(doc["components"]["schemas"]["ProblemDetails"].is_object());
        assert!(doc["components"]["parameters"]["IdempotencyKeyHeader"].is_object());

        // Verify every single $ref resolves inside components.
        let mut refs = Vec::new();
        collect_refs(&doc, &mut refs);
        assert!(!refs.is_empty(), "expected $ref pointers in OpenAPI spec");
        for r in &refs {
            assert!(
                resolve_json_pointer(&doc, r).is_some(),
                "unresolved OpenAPI $ref: {r}"
            );
        }
    }

    #[test]
    fn openapi_spec_matches_checked_in_snapshot() {
        let snapshot_path =
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi/v2.json"));
        if std::env::var_os("UPDATE_OPENAPI_SNAPSHOT").is_some() {
            if let Some(parent) = snapshot_path.parent() {
                std::fs::create_dir_all(parent).expect("create openapi dir");
            }
            std::fs::write(snapshot_path, openapi_spec_json())
                .expect("write crates/smsg-http/openapi/v2.json");
        }
        let checked_in = std::fs::read_to_string(snapshot_path)
            .expect("crates/smsg-http/openapi/v2.json must exist");
        assert_eq!(
            openapi_spec_json(),
            checked_in,
            "live openapi_spec_json() drifted from checked-in crates/smsg-http/openapi/v2.json"
        );
    }
}
