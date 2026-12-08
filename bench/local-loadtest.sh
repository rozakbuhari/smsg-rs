#!/usr/bin/env bash
# One-call local Docker launcher for smsg-rs SMPP load testing.
# Spins up:
#   1. smsg-lt-smsc  (mock upstream carrier SMSC on :2776 with DLR support)
#   2. smsg-lt-gw    (standalone smsg-rs gateway on :1401/:1402/:2775/:50051/:8991)
#   3. smsg-lt-web   (Melrose-style SMPP Load Test Web UI on http://127.0.0.1:8999)
# Bootstraps group, ESME user, upstream SMPP connector, and default MT route,
# streams prefixed logs from all containers, and tears down all Docker resources
# automatically when you press Ctrl+C or exit.

set -Eeuo pipefail

# ── Defaults (override via env vars or CLI flags) ────────────────────────────
IMAGE="${IMAGE:-ghcr.io/rozakbuhari/smsg-rs:v0.5.4}"
BUILD_LOCAL=0
NO_PULL=0
KEEP_LOGS=0
CLI_SMOKE=0

SMSC_LATENCY_MS="${SMSC_LATENCY_MS:-20}"
SMSC_WINDOW="${SMSC_WINDOW:-512}"
CONNECTOR_BINDS="${CONNECTOR_BINDS:-8}"

ESME_USER="${ESME_USER:-esme1}"
ESME_PASS="${ESME_PASS:-esme1pw}"

HTTP_PORT="${HTTP_PORT:-1401}"
REST_PORT="${REST_PORT:-1402}"
SMPP_PORT="${SMPP_PORT:-2775}"
GRPC_PORT="${GRPC_PORT:-50051}"
ADMIN_PORT="${ADMIN_PORT:-8991}"
WEB_PORT="${WEB_PORT:-8999}"

PREFIX="smsg-lt"
NET_NAME="${PREFIX}-net"
VOL_NAME="${PREFIX}-data"
C_SMSC="${PREFIX}-smsc"
C_GW="${PREFIX}-gw"
C_WEB="${PREFIX}-web"

TMP_DIR=""
LOG_FILE=""
LOG_PIDS=()
CLEANED_UP=0

# ── Colors & Logging ─────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
  C_MAGENTA=$'\033[35m'
  C_CYAN=$'\033[36m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_MAGENTA="" C_CYAN=""
fi

ts() { date '+%H:%M:%S'; }
emit() {
  local line="$1"
  printf '%s\n' "$line"
  if [[ -n "$LOG_FILE" && -w "$(dirname "$LOG_FILE")" ]]; then
    printf '%s\n' "$line" >> "$LOG_FILE"
  fi
}
log_info() { emit "${C_DIM}[$(ts)]${C_RESET} ${C_BLUE}[INFO]${C_RESET}  $*"; }
log_ok()   { emit "${C_DIM}[$(ts)]${C_RESET} ${C_GREEN}[OK]${C_RESET}    $*"; }
log_warn() { emit "${C_DIM}[$(ts)]${C_RESET} ${C_YELLOW}[WARN]${C_RESET}  $*"; }
log_err()  { emit "${C_DIM}[$(ts)]${C_RESET} ${C_RED}[ERROR]${C_RESET} $*" >&2; }

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Spins up a local Docker SMPP load-testing stack (mock SMSC + smsg-rs gateway +
browser Load Test UI), provisions user/connector/route, streams logs, and
cleans up all containers, network, and volumes automatically on exit.

Options:
  --image <ref>         Docker image to run (default: $IMAGE)
  --build               Build smsg-rs:local from deploy/docker/Dockerfile
  --no-pull             Skip docker pull if image is already present locally
  --latency-ms <ms>     Mock SMSC response latency in ms (default: $SMSC_LATENCY_MS)
  --binds <n>           Upstream SMPP connector binds (default: $CONNECTOR_BINDS)
  --web-port <port>     Host loopback port for Load Test UI (default: $WEB_PORT)
  --admin-port <port>   Host loopback port for Admin UI (default: $ADMIN_PORT)
  --cli-test            Run a 10s headless ESME SMPP load test and exit
  --keep-logs           Save combined log transcript to /tmp/smsg-loadtest-*.log
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image)      IMAGE="$2"; shift 2 ;;
    --build)      BUILD_LOCAL=1; shift ;;
    --no-pull)    NO_PULL=1; shift ;;
    --latency-ms) SMSC_LATENCY_MS="$2"; shift 2 ;;
    --binds)      CONNECTOR_BINDS="$2"; shift 2 ;;
    --web-port)   WEB_PORT="$2"; shift 2 ;;
    --admin-port) ADMIN_PORT="$2"; shift 2 ;;
    --cli-test)   CLI_SMOKE=1; shift ;;
    --keep-logs)  KEEP_LOGS=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            log_err "Unknown option: $1"; usage; exit 1 ;;
  esac
done

# ── Cleanup Trap (runs on Ctrl+C, SIGTERM, error, or normal exit) ────────────
cleanup() {
  local exit_code=$?
  if [[ "$CLEANED_UP" -eq 1 ]]; then
    return
  fi
  CLEANED_UP=1
  trap - EXIT INT TERM

  echo ""
  log_info "Shutting down local load-test stack (exit_code=${exit_code})..."

  # Stop log followers first so teardown doesn't spam broken-pipe messages
  for pid in "${LOG_PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done

  # Print quick final gateway summary if gateway is still reachable
  if docker ps -q -f "name=^${C_GW}$" | grep -q . && [[ -n "${SMSG_ADMIN_TOKEN:-}" ]]; then
    log_info "Final gateway metrics snapshot:"
    curl -fsS --max-time 2 "http://127.0.0.1:${HTTP_PORT}/metrics" 2>/dev/null \
      | grep -E '^(smppsapi_submit_sm_count|smppsapi_deliver_sm_count|smppc_submit_sm_count|smppsapi_bound_connections_count)' \
      | sed 's/^/    /' || true
  fi

  log_info "Removing containers (${C_WEB}, ${C_GW}, ${C_SMSC})..."
  docker rm -f "$C_WEB" "$C_GW" "$C_SMSC" >/dev/null 2>&1 || true

  log_info "Removing Docker volume (${VOL_NAME}) and network (${NET_NAME})..."
  docker volume rm -f "$VOL_NAME" >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true

  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    if [[ "$KEEP_LOGS" -eq 1 && -n "$LOG_FILE" && -f "$LOG_FILE" ]]; then
      local saved="/tmp/smsg-loadtest-$(date '+%Y%m%d-%H%M%S').log"
      cp "$LOG_FILE" "$saved"
      log_info "Saved log transcript to ${saved}"
    fi
    rm -rf "$TMP_DIR"
  fi

  log_ok "Cleanup complete."
  exit "$exit_code"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── Helper wrappers ──────────────────────────────────────────────────────────
smsgctl() {
  docker exec \
    -e SMSG_ADMIN_URL="http://127.0.0.1:8991" \
    -e SMSG_ADMIN_TOKEN="$SMSG_ADMIN_TOKEN" \
    "$C_GW" /usr/local/bin/smsgctl "$@"
}

wait_http() {
  local name="$1" url="$2" timeout="${3:-30}"
  local start
  start=$(date +%s)
  while true; do
    if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
      return 0
    fi
    if (( $(date +%s) - start >= timeout )); then
      log_err "Timed out waiting for ${name} (${url}) after ${timeout}s"
      return 1
    fi
    sleep 0.5
  done
}

follow_container_logs() {
  local container="$1" tag="$2" color="$3"
  (
    docker logs -f --since 1s "$container" 2>&1 | while IFS= read -r line; do
      emit "${C_DIM}[$(ts)]${C_RESET} ${color}[${tag}]${C_RESET} ${line}"
    done
  ) &
  LOG_PIDS+=("$!")
}

# ── Preflight Checks ─────────────────────────────────────────────────────────
for bin in docker curl openssl; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    log_err "Missing required command: $bin"
    exit 1
  fi
done

if ! docker info >/dev/null 2>&1; then
  log_err "Docker daemon is not reachable. Start Docker and retry."
  exit 1
fi

TMP_DIR="$(mktemp -d -t smsg-loadtest-XXXXXX)"
LOG_FILE="${TMP_DIR}/session.log"
touch "$LOG_FILE"

log_info "Temp workspace: ${TMP_DIR}"

# Clear any leftovers from an ungraceful previous run
docker rm -f "$C_WEB" "$C_GW" "$C_SMSC" >/dev/null 2>&1 || true
docker volume rm -f "$VOL_NAME" >/dev/null 2>&1 || true
docker network rm "$NET_NAME" >/dev/null 2>&1 || true

# ── Step 0: Acquire Docker Image ─────────────────────────────────────────────
if [[ "$BUILD_LOCAL" -eq 1 ]]; then
  REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  IMAGE="smsg-rs:local"
  log_info "Building local image ${IMAGE} from ${REPO_ROOT}/deploy/docker/Dockerfile..."
  docker build -f "${REPO_ROOT}/deploy/docker/Dockerfile" -t "$IMAGE" "$REPO_ROOT"
elif [[ "$NO_PULL" -eq 0 ]]; then
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    log_info "Using local image ${IMAGE} (pass --image or run 'docker pull ${IMAGE}' to refresh)"
  else
    log_info "Pulling Docker image ${IMAGE}..."
    docker pull "$IMAGE"
  fi
fi
log_ok "Image ready: ${IMAGE}"

# ── Step 1: Network, Volume & Mock Upstream SMSC ─────────────────────────────
log_info "Creating Docker network (${NET_NAME}) and volume (${VOL_NAME})..."
docker network create "$NET_NAME" >/dev/null
docker volume create "$VOL_NAME" >/dev/null

log_info "Starting mock upstream SMSC (${C_SMSC}:2776, latency=${SMSC_LATENCY_MS}ms, window=${SMSC_WINDOW}, DLR=on)..."
docker run -d --name "$C_SMSC" \
  --network "$NET_NAME" \
  "$IMAGE" \
  sim smsc --bind 0.0.0.0:2776 --latency-ms "$SMSC_LATENCY_MS" --window "$SMSC_WINDOW" --dlr >/dev/null
log_ok "Mock SMSC started."

# ── Step 2: Standalone smsg-rs Gateway ───────────────────────────────────────
export SMSG_ADMIN_TOKEN
SMSG_ADMIN_TOKEN="$(openssl rand -hex 32)"

cat <<'EOF' > "${TMP_DIR}/smsg.toml"
mode = "standalone"
data_dir = "/var/lib/smsg"

[http]
legacy_bind = "0.0.0.0:1401"
rest_bind = "0.0.0.0:1402"

[smpp_server]
bind = "0.0.0.0:2775"
system_id = "smsg-local"
bind_timeout_secs = 30
enquire_link_interval_secs = 30
inactivity_timeout_secs = 300
response_timeout_secs = 60
pdu_read_timeout_secs = 10
max_unauthenticated_conns = 512

[grpc]
bind = "0.0.0.0:50051"

[admin]
bind = "0.0.0.0:8991"
insecure_dev_admin = false

[security]
allow_private_webhooks = true
allowed_webhook_cidrs = []

[compat]
jasmin_rest_quirks = true
long_content_max_parts = 5
long_content_split = "sar"
dlr_pdu_mode = "deliver_sm"
billing_http = true
billing_smpps = true

[logging]
level = "info"
json = false
log_privacy = true
EOF

log_info "Starting smsg-rs gateway (${C_GW})..."
docker run -d --name "$C_GW" \
  --network "$NET_NAME" \
  -e SMSG_ADMIN_TOKEN="$SMSG_ADMIN_TOKEN" \
  -v "${TMP_DIR}/smsg.toml:/etc/smsg/smsg.toml:ro" \
  -v "${VOL_NAME}:/var/lib/smsg" \
  -p "127.0.0.1:${HTTP_PORT}:1401" \
  -p "127.0.0.1:${REST_PORT}:1402" \
  -p "127.0.0.1:${SMPP_PORT}:2775" \
  -p "127.0.0.1:${GRPC_PORT}:50051" \
  -p "127.0.0.1:${ADMIN_PORT}:8991" \
  "$IMAGE" >/dev/null

wait_http "smsg-rs gateway" "http://127.0.0.1:${HTTP_PORT}/ping" 30
log_ok "Gateway healthy (http://127.0.0.1:${HTTP_PORT}/ping -> smsg-rs/PONG)."

# ── Step 3: Provision Group, User, Upstream SMPP Connector & Default Route ───
log_info "Provisioning group 'loadtest' and ESME user '${ESME_USER}'..."
smsgctl groups create loadtest >/dev/null
curl -fsS -X POST "http://127.0.0.1:${ADMIN_PORT}/admin/users" \
  -H "Authorization: Bearer ${SMSG_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"uid\": \"${ESME_USER}\",
    \"gid\": \"loadtest\",
    \"username\": \"${ESME_USER}\",
    \"password\": \"${ESME_PASS}\"
  }" >/dev/null

log_info "Provisioning upstream SMPP connector 'carrier_sim' (${C_SMSC}:2776, binds=${CONNECTOR_BINDS})..."
curl -fsS -X POST "http://127.0.0.1:${ADMIN_PORT}/admin/connectors/smpp" \
  -H "Authorization: Bearer ${SMSG_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"cid\": \"carrier_sim\",
    \"host\": \"${C_SMSC}\",
    \"port\": 2776,
    \"binds\": ${CONNECTOR_BINDS},
    \"max_window\": ${SMSC_WINDOW},
    \"tls\": {
      \"enabled\": false,
      \"ca_path\": null,
      \"cert_path\": null,
      \"key_path\": null,
      \"danger_accept_invalid_certs\": false
    },
    \"bind_mode\": \"transceiver\",
    \"username\": \"gw\",
    \"password\": \"gwpw\",
    \"system_type\": \"\",
    \"addr_range\": null,
    \"bind_ton\": 0,
    \"bind_npi\": 0,
    \"source_addr\": null,
    \"source_addr_ton\": 2,
    \"source_addr_npi\": 1,
    \"dest_addr_ton\": 1,
    \"dest_addr_npi\": 1,
    \"auto_detect_ton_npi\": false,
    \"service_type\": \"\",
    \"esm_class\": 3,
    \"protocol_id\": 0,
    \"priority_flag\": 0,
    \"validity_period\": null,
    \"replace_if_present_flag\": 0,
    \"sm_default_msg_id\": 0,
    \"data_coding\": 0,
    \"bind_timeout_secs\": 30,
    \"enquire_link_interval_secs\": 30,
    \"inactivity_timeout_secs\": 300,
    \"response_timeout_secs\": 120,
    \"pdu_read_timeout_secs\": 10,
    \"reconnect_on_loss\": true,
    \"reconnect_on_loss_delay_secs\": 5,
    \"reconnect_on_failure\": true,
    \"reconnect_on_failure_delay_secs\": 5,
    \"submit_throughput\": 0.0,
    \"requeue_delay_secs\": 120,
    \"dlr_expiry_secs\": 86400,
    \"dlr_msgid_base\": \"Same\",
    \"custom_tlvs\": [],
    \"log_privacy\": true,
    \"enabled\": true
  }" >/dev/null

log_info "Adding default MT route (order 0 -> carrier_sim)..."
smsgctl routes add-mt --order 0 --kind default --connector carrier_sim --rate 0 >/dev/null

# Wait briefly for upstream SMPP binds to establish and run smoke check
sleep 1
SMOKE_OUT="$(curl -fsS "http://127.0.0.1:${HTTP_PORT}/send?username=${ESME_USER}&password=${ESME_PASS}&to=628123456789&from=SMSG&content=smoke+test")"
log_ok "Provisioning verified (smoke /send -> ${SMOKE_OUT})."

# ── Step 4: Start Browser SMPP Load Test UI (smsg sim web) ───────────────────
log_info "Starting browser SMPP Load Test UI (${C_WEB} -> http://127.0.0.1:${WEB_PORT})..."
docker run -d --name "$C_WEB" \
  --network "$NET_NAME" \
  -p "127.0.0.1:${WEB_PORT}:8999" \
  "$IMAGE" \
  sim web \
    --bind 0.0.0.0:8999 \
    --host "$C_GW" \
    --port 2775 \
    --system-id "$ESME_USER" \
    --password "$ESME_PASS" >/dev/null

wait_http "smsg sim web" "http://127.0.0.1:${WEB_PORT}/api/health" 20
log_ok "Load Test Web UI ready."

# ── Step 5: Banner + Interactive Mode or One-Shot CLI Load Test ──────────────
cat <<EOF

${C_BOLD}════════════════════════════════════════════════════════════════════════${C_RESET}
${C_GREEN}${C_BOLD}  smsg-rs Local Docker Load-Test Stack Ready${C_RESET}
${C_BOLD}════════════════════════════════════════════════════════════════════════${C_RESET}
  ${C_BOLD}Load Test Web UI:${C_RESET}  http://127.0.0.1:${WEB_PORT}
  ${C_BOLD}Admin Web UI:${C_RESET}      http://127.0.0.1:${ADMIN_PORT}/ui
  ${C_BOLD}Admin Token:${C_RESET}       ${SMSG_ADMIN_TOKEN}
  ${C_BOLD}SMPP Server:${C_RESET}       127.0.0.1:${SMPP_PORT} (in-network: ${C_GW}:2775)
  ${C_BOLD}ESME Credentials:${C_RESET}  ${ESME_USER} / ${ESME_PASS}
  ${C_BOLD}Upstream SMSC:${C_RESET}     ${C_SMSC}:2776 (${CONNECTOR_BINDS} binds, ${SMSC_LATENCY_MS}ms latency, DLR on)
  ${C_BOLD}Metrics:${C_RESET}           http://127.0.0.1:${HTTP_PORT}/metrics

  ${C_DIM}Headless CLI example (run in another terminal):${C_RESET}
    docker run --rm --network ${NET_NAME} ${IMAGE} \\
      sim esme --target ${C_GW}:2775 --system-id ${ESME_USER} --password ${ESME_PASS} \\
      --binds 8 --window 64 --rate 5000 --duration-secs 15 --dest-range 1000 --dlr --live
${C_BOLD}════════════════════════════════════════════════════════════════════════${C_RESET}

EOF

if [[ "$CLI_SMOKE" -eq 1 ]]; then
  log_info "Running 10-second headless SMPP ESME load test (--cli-test)..."
  docker run --rm --network "$NET_NAME" "$IMAGE" \
    sim esme \
      --target "${C_GW}:2775" \
      --system-id "$ESME_USER" \
      --password "$ESME_PASS" \
      --binds 4 --window 64 --rate 2000 --duration-secs 10 \
      --dest-addr 628120000000 --dest-range 1000 \
      --dlr --live
  log_ok "Headless load test finished; triggering automatic cleanup."
  exit 0
fi

log_info "Streaming live container logs — press Ctrl+C to stop and clean up everything."
follow_container_logs "$C_SMSC" "smsc" "$C_YELLOW"
follow_container_logs "$C_GW"   "gw"   "$C_CYAN"
follow_container_logs "$C_WEB"  "web"  "$C_MAGENTA"

# Wait until interrupted by Ctrl+C / SIGTERM
wait
