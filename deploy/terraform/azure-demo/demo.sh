#!/usr/bin/env bash
set -euo pipefail

# On-demand controller for the smsg-rs Azure demo VMs.
# Keeps compute billing at $0 when idle and enforces an automatic deallocate
# timer (Azure cloud auto-shutdown where supported, or a local systemd user
# timer in newer regions like indonesiacentral without DevTestLab/schedules).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${SCRIPT_DIR}/$(basename "${BASH_SOURCE[0]}")"
LOCAL_TIMER_UNIT="smsg-demo-autostop"

RG="${SMSG_AZURE_RG:-}"
GW_VM="${SMSG_GW_VM:-vm-smsg-gw}"
SIM_VM="${SMSG_SIM_VM:-vm-smsg-sim}"
DOMAIN="${SMSG_DOMAIN:-}"
GW_SUB="${SMSG_GW_SUBDOMAIN:-gw}"
ADMIN_SUB="${SMSG_ADMIN_SUBDOMAIN:-admin}"
SIM_SUB="${SMSG_SIM_SUBDOMAIN:-sim}"

# Read simple string overrides from terraform.tfvars when env vars are unset.
read_tfvar() {
  local key="$1"
  local file="$SCRIPT_DIR/terraform.tfvars"
  [ -f "$file" ] || return 0
  awk -F'=' -v k="$key" '
    $1 ~ "^[[:space:]]*" k "[[:space:]]*$" {
      val = $2
      sub(/#.*$/, "", val)
      gsub(/^[[:space:]]*"|"[[:space:]]*$/, "", val)
      print val
      exit
    }
  ' "$file"
}

[ -n "$RG" ]     || RG="$(read_tfvar resource_group_name)"
[ -n "$RG" ]     || RG="rg-smsg-demo"
[ -n "$DOMAIN" ] || DOMAIN="$(read_tfvar domain)"
[ -n "$DOMAIN" ] || DOMAIN="smsg-rs.dev"

GW_SUB_VAL="$(read_tfvar gw_subdomain)";       [ -n "$GW_SUB_VAL" ]    && GW_SUB="$GW_SUB_VAL"
ADMIN_SUB_VAL="$(read_tfvar admin_subdomain)"; [ -n "$ADMIN_SUB_VAL" ] && ADMIN_SUB="$ADMIN_SUB_VAL"
SIM_SUB_VAL="$(read_tfvar sim_subdomain)";     [ -n "$SIM_SUB_VAL" ]   && SIM_SUB="$SIM_SUB_VAL"

GW_FQDN="${GW_SUB}.${DOMAIN}"
ADMIN_FQDN="${ADMIN_SUB}.${DOMAIN}"
SIM_FQDN="${SIM_SUB}.${DOMAIN}"

usage() {
  cat <<EOF
Usage: $(basename "$0") <command> [args]

Commands:
  start [hours]    Start both demo VMs and arm auto-deallocate for now + <hours> (default: 4, max: 23).
  extend [hours]   Push auto-deallocate timer forward to now + <hours> (default: 2, max: 23).
  stop             Deallocate both VMs immediately (stops compute billing; keeps IPs & disks).
  status           Show VM power states, public IPs, and active auto-shutdown timers.

Environment overrides:
  SMSG_AZURE_RG    Azure Resource Group (default from terraform.tfvars or 'rg-smsg-demo')
  SMSG_DOMAIN      Base domain (default from terraform.tfvars or 'smsg-rs.dev')
EOF
}

require_az() {
  if ! command -v az >/dev/null 2>&1; then
    echo "Error: Azure CLI ('az') not found on PATH." >&2
    exit 1
  fi
  if ! az account show >/dev/null 2>&1; then
    echo "Error: Not logged into Azure. Run: az login" >&2
    exit 1
  fi
}

validate_hours() {
  local h="$1"
  if ! [[ "$h" =~ ^[0-9]+$ ]] || [ "$h" -lt 1 ] || [ "$h" -gt 23 ]; then
    echo "Error: hours must be an integer between 1 and 23 (got '$h')." >&2
    exit 1
  fi
}

cancel_local_timer() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user stop "${LOCAL_TIMER_UNIT}.timer" >/dev/null 2>&1 || true
    systemctl --user reset-failed "${LOCAL_TIMER_UNIT}.timer" "${LOCAL_TIMER_UNIT}.service" >/dev/null 2>&1 || true
  fi
}

arm_local_timer() {
  local hours="$1"
  local stop_local="$2"
  cancel_local_timer
  if ! command -v systemd-run >/dev/null 2>&1; then
    echo "Warning: systemd-run not found; remember to run './demo.sh stop' manually after ${hours}h." >&2
    return 0
  fi
  systemd-run --user \
    --unit="${LOCAL_TIMER_UNIT}" \
    --description="Auto-deallocate smsg-rs Azure demo VMs" \
    --on-active="${hours}h" \
    --timer-property=AccuracySec=1min \
    --setenv="PATH=${PATH}" \
    --setenv="SMSG_AZURE_RG=${RG}" \
    --setenv="SMSG_DOMAIN=${DOMAIN}" \
    /bin/bash -lc "'${SCRIPT_PATH}' stop" >/dev/null
  echo "Local systemd user timer armed (${LOCAL_TIMER_UNIT}.timer): VMs will deallocate at ${stop_local}."
}

set_auto_shutdown() {
  local hours="$1"
  local stop_utc stop_local
  stop_utc="$(date -u -d "+${hours} hours" +%H%M)"
  stop_local="$(date -d "+${hours} hours" '+%Y-%m-%d %H:%M %Z')"

  echo "Arming auto-deallocate for ${stop_utc} UTC (${stop_local})..."
  if az vm auto-shutdown -g "$RG" -n "$GW_VM" --time "$stop_utc" >/dev/null 2>&1 \
     && az vm auto-shutdown -g "$RG" -n "$SIM_VM" --time "$stop_utc" >/dev/null 2>&1; then
    cancel_local_timer
    echo "Azure cloud auto-shutdown armed: VMs will automatically deallocate at ${stop_local}."
  else
    echo "Azure cloud auto-shutdown unavailable in this region; falling back to local systemd user timer..."
    arm_local_timer "$hours" "$stop_local"
  fi
}

vm_ids() {
  az vm list -g "$RG" \
    --query "[?name=='${GW_VM}' || name=='${SIM_VM}'].id" \
    -o tsv
}

cmd_start() {
  local hours="${1:-4}"
  validate_hours "$hours"
  require_az

  mapfile -t IDS < <(vm_ids)
  if [ "${#IDS[@]}" -eq 0 ]; then
    echo "Error: No demo VMs found in resource group '${RG}'. Run 'terraform apply' first." >&2
    exit 1
  fi

  echo "Starting ${SIM_VM} and ${GW_VM} in '${RG}'..."
  az vm start --ids "${IDS[@]}" >/dev/null

  set_auto_shutdown "$hours"

  echo "Waiting for https://${GW_FQDN}/ping ..."
  local ready=0
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 3 "https://${GW_FQDN}/ping" 2>/dev/null | grep -q "PONG"; then
      ready=1
      break
    fi
    sleep 3
  done

  echo
  if [ "$ready" -eq 1 ]; then
    echo "Demo environment is UP and healthy!"
  else
    echo "VMs are running, but https://${GW_FQDN}/ping did not answer yet (check DNS or Caddy ACME status)."
  fi
  echo "  Admin UI : https://${ADMIN_FQDN}/ui"
  echo "  Sim UI   : https://${SIM_FQDN}"
  echo "  Gateway  : https://${GW_FQDN}  (SMPP: ${GW_FQDN}:2775)"
  echo
  echo "Run './demo.sh stop' when your demo finishes early to save credits."
}

cmd_extend() {
  local hours="${1:-2}"
  validate_hours "$hours"
  require_az
  set_auto_shutdown "$hours"
}

cmd_stop() {
  require_az
  cancel_local_timer

  mapfile -t IDS < <(vm_ids)
  if [ "${#IDS[@]}" -eq 0 ]; then
    echo "No demo VMs found in resource group '${RG}'."
    exit 0
  fi

  echo "Deallocating ${GW_VM} and ${SIM_VM} in '${RG}'..."
  az vm deallocate --ids "${IDS[@]}" >/dev/null
  echo "Both VMs are deallocated (compute billing stopped; static IPs & disks preserved)."
}

cmd_status() {
  require_az
  echo "=== VMs in ${RG} ==="
  az vm list -g "$RG" -d \
    --query "[?name=='${GW_VM}' || name=='${SIM_VM}'].{Name:name, PowerState:powerState, Size:hardwareProfile.vmSize, PublicIP:publicIps, PrivateIP:privateIps}" \
    -o table

  echo
  echo "=== Scheduled Auto-Shutdown ==="
  local sub_id found_azure=0
  sub_id="$(az account show --query id -o tsv)"
  for vm in "$GW_VM" "$SIM_VM"; do
    sched_id="/subscriptions/${sub_id}/resourceGroups/${RG}/providers/Microsoft.DevTestLab/schedules/shutdown-computevm-${vm}"
    if sched_info="$(az resource show --ids "$sched_id" --query '[properties.status, properties.dailyRecurrence.time, properties.timeZoneId]' -o tsv 2>/dev/null)"; then
      printf "  Azure %-14s %s\n" "$vm" "$sched_info"
      found_azure=1
    fi
  done
  if [ "$found_azure" -eq 0 ]; then
    if command -v systemctl >/dev/null 2>&1 && systemctl --user is-active --quiet "${LOCAL_TIMER_UNIT}.timer" 2>/dev/null; then
      local timer_line
      timer_line="$(systemctl --user list-timers "${LOCAL_TIMER_UNIT}.timer" --no-pager --no-legend | awk '{print $1, $2, $3, $4, "(" $5, $6 ")"}')"
      echo "  Local systemd timer (${LOCAL_TIMER_UNIT}.timer): Active -> ${timer_line}"
    else
      echo "  (no auto-shutdown timer active)"
    fi
  fi
}

case "${1:-}" in
  start)  cmd_start "${2:-4}" ;;
  extend) cmd_extend "${2:-2}" ;;
  stop)   cmd_stop ;;
  status) cmd_status ;;
  -h|--help|help|"") usage ;;
  *) echo "Unknown command: $1" >&2; usage; exit 1 ;;
esac
