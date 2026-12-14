#!/usr/bin/env bash
# verify.sh — staged deterministic quality-gate runner mirroring CONSTRAINTS.md.
# Usage:
#   scripts/verify.sh fast [--crate <pkg>]... [--base <ref>]
#   scripts/verify.sh task [--crate <pkg>]... [--base <ref>]
#   scripts/verify.sh pr   [--base <ref>]
#
# Exit codes: 0 pass, non-zero fail (never masks scanner/tool errors).

set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

# In linked git worktrees, share the primary repo's Cargo target dir by default
# to avoid duplicating multi-GB Rust build caches on disk.
if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
  GIT_COMMON_DIR="$(git rev-parse --git-common-dir)"
  if [[ "$GIT_COMMON_DIR" != ".git" ]]; then
    PRIMARY_ROOT="$(cd "$GIT_COMMON_DIR/.." && pwd)"
    export CARGO_TARGET_DIR="$PRIMARY_ROOT/target"
  fi
fi

STAGE="${1:-}"
if [[ -z "$STAGE" || ! "$STAGE" =~ ^(fast|task|pr)$ ]]; then
  echo "Usage: $0 <fast|task|pr> [--crate <pkg>]... [--base <ref>]" >&2
  exit 2
fi
shift

BASE=""
CRATES=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --base)
      BASE="${2:-}"
      shift 2
      ;;
    --crate|-p)
      CRATES+=("${2:-}")
      shift 2
      ;;
    *)
      echo "verify.sh: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$BASE" ]]; then
  if git rev-parse --verify origin/main >/dev/null 2>&1; then
    BASE="origin/main"
  elif git rev-parse --verify main >/dev/null 2>&1; then
    BASE="main"
  else
    echo "verify.sh: could not resolve base ref (origin/main or main)" >&2
    exit 2
  fi
fi

MERGE_BASE="$(git merge-base "$BASE" HEAD)"

# Collect changed files (tracked diff vs merge-base + untracked)
mapfile -t CHANGED_FILES < <(
  {
    git diff --name-only "$MERGE_BASE" --
    git ls-files --others --exclude-standard
  } | awk 'NF' | sort -u
)

detect_touched_crates() {
  local f c
  for f in "${CHANGED_FILES[@]}"; do
    if [[ "$f" =~ ^crates/([^/]+)/ ]]; then
      c="${BASH_REMATCH[1]}"
      echo "$c"
    elif [[ "$f" == "Cargo.toml" || "$f" == "Cargo.lock" ]]; then
      echo "__WORKSPACE__"
    fi
  done | sort -u
}

has_matching_change() {
  local pattern="$1"
  local f
  for f in "${CHANGED_FILES[@]}"; do
    if [[ "$f" =~ $pattern ]]; then
      return 0
    fi
  done
  return 1
}

read_workspace_ratchet() {
  python3 - "$REPO_ROOT/CONSTRAINTS.md" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"Workspace Rust line coverage\s*\|\s*([0-9]+(?:\.[0-9]+)?)%", text)
if not m:
    print("verify.sh: could not parse Workspace Rust line coverage baseline from CONSTRAINTS.md", file=sys.stderr)
    sys.exit(2)
baseline = float(m.group(1))
# 0.5% ratchet tolerance per CONSTRAINTS.md
print(f"{max(0.0, baseline - 0.5):.2f}")
PY
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "verify.sh: required tool not found on PATH: $1" >&2
    exit 2
  fi
}

run_fast() {
  local scope="$1" # "diff" or "workspace"
  echo "==> [fast] cargo fmt --all --check"
  cargo fmt --all --check

  if [[ "$scope" == "workspace" ]]; then
    echo "==> [fast] cargo clippy --workspace --all-targets -- -D warnings"
    cargo clippy --workspace --all-targets -- -D warnings
  else
    local pkgs=("${CRATES[@]}")
    if [[ ${#pkgs[@]} -eq 0 ]]; then
      mapfile -t pkgs < <(detect_touched_crates)
    fi
    if [[ ${#pkgs[@]} -eq 0 ]]; then
      echo "==> [fast] clippy skipped (no Rust crate files changed)"
    elif printf '%s\n' "${pkgs[@]}" | grep -qx '__WORKSPACE__'; then
      echo "==> [fast] cargo clippy --workspace --all-targets -- -D warnings"
      cargo clippy --workspace --all-targets -- -D warnings
    else
      local p_args=()
      for p in "${pkgs[@]}"; do p_args+=(-p "$p"); done
      echo "==> [fast] cargo clippy ${p_args[*]} --all-targets -- -D warnings"
      cargo clippy "${p_args[@]}" --all-targets -- -D warnings
    fi
  fi

  echo "==> [fast] floor-guard"
  node scripts/floor-guard.mjs --base "$BASE"

  echo "==> [fast] boundary-guard"
  node scripts/boundary-guard.mjs --base "$BASE"

  echo "==> [fast] gitleaks"
  require_cmd gitleaks
  gitleaks dir . --redact --no-banner
}

run_proto_checks() {
  require_cmd buf
  echo "==> [contract] buf lint"
  buf lint
  if git rev-parse --verify main >/dev/null 2>&1; then
    echo "==> [contract] buf breaking --against .git#branch=main"
    buf breaking --against '.git#branch=main'
  fi
}

run_docs_gen_check() {
  echo "==> [docs] verify generated SMPP & API reference docs are fresh"
  node site/scripts/generate-smpp-reference.mjs
  node site/scripts/sync-api-specs.mjs
  git diff --exit-code -- \
    site/src/content/docs/reference/smpp-status-codes.md \
    site/src/content/docs/reference/smpp-tlvs.md \
    site/public/openapi/v2.json \
    site/src/content/docs/reference/grpc-v2.md
}

case "$STAGE" in
  fast)
    run_fast "diff"
    ;;

  task)
    run_fast "diff"

    pkgs=("${CRATES[@]}")
    if [[ ${#pkgs[@]} -eq 0 ]]; then
      mapfile -t pkgs < <(detect_touched_crates)
    fi

    if [[ ${#pkgs[@]} -gt 0 ]]; then
      LCOV_TMP="$(mktemp /tmp/smsg-task-XXXXXX.lcov)"
      trap 'rm -f "$LCOV_TMP"' EXIT
      if printf '%s\n' "${pkgs[@]}" | grep -qx '__WORKSPACE__'; then
        echo "==> [task] cargo llvm-cov nextest --workspace (non-chaos)"
        cargo llvm-cov nextest --workspace -E 'not binary(cluster_ha_and_chaos)' --failure-output immediate-final --lcov --output-path "$LCOV_TMP"
      else
        p_args=()
        for p in "${pkgs[@]}"; do p_args+=(-p "$p"); done
        echo "==> [task] cargo llvm-cov nextest ${p_args[*]} (non-chaos)"
        cargo llvm-cov nextest "${p_args[@]}" -E 'not binary(cluster_ha_and_chaos)' --failure-output immediate-final --lcov --output-path "$LCOV_TMP"
      fi
      echo "==> [task] diff-coverage (changed >= 80.0%)"
      python3 scripts/diff-coverage.py --lcov "$LCOV_TMP" --base "$BASE" --changed-min 80.0 --smpp-server-min 92.0
    else
      echo "==> [task] Rust coverage skipped (no Rust crate files changed)"
    fi

    if has_matching_change '^(proto/|buf\.yaml$)'; then
      run_proto_checks
    fi

    if has_matching_change '^(crates/smsg-smpp/src/(status|tlv)\.rs|crates/smsg-engine/src/egress\.rs|crates/smsg-http/openapi/v2\.json|proto/smsg/v2/gateway\.proto|site/scripts/)'; then
      run_docs_gen_check
    fi
    ;;

  pr)
    run_fast "workspace"

    echo "==> [pr] wasm32 check (smsg-wasm)"
    cargo check -p smsg-wasm --target wasm32-unknown-unknown

    echo "==> [pr] cargo deny check"
    cargo deny check

    run_proto_checks

    LCOV_TMP="$(mktemp /tmp/smsg-pr-XXXXXX.lcov)"
    trap 'rm -f "$LCOV_TMP"' EXIT
    echo "==> [pr] cargo llvm-cov nextest --workspace (non-chaos)"
    cargo llvm-cov nextest --workspace -E 'not binary(cluster_ha_and_chaos)' --failure-output immediate-final --lcov --output-path "$LCOV_TMP"

    WS_MIN="$(read_workspace_ratchet)"
    echo "==> [pr] diff-coverage (changed >= 80.0%, SMPP server >= 92.0%, workspace >= ${WS_MIN}%)"
    python3 scripts/diff-coverage.py \
      --lcov "$LCOV_TMP" \
      --base "$BASE" \
      --changed-min 80.0 \
      --smpp-server-min 92.0 \
      --require-smpp-server \
      --workspace-min "$WS_MIN"

    if has_matching_change '^(Cargo\.toml|site/|docs/|proto/smsg/v2/gateway\.proto|buf\.yaml|crates/smsg-http/openapi/v2\.json|crates/smsg-wasm/|crates/smsg-smpp/src/(status|tlv)\.rs|crates/smsg-engine/src/egress\.rs|bench/RESULTS\.md|\.github/workflows/docs\.yml)$'; then
      run_docs_gen_check
      if [[ -d site/node_modules ]]; then
        echo "==> [pr] Astro site build & link validation"
        npm --prefix site run build
      else
        echo "==> [pr] site/node_modules not installed locally; run 'npm --prefix site ci && npm --prefix site run build' before merging site changes"
      fi
    fi
    ;;
esac

echo "==> verify.sh [$STAGE]: ALL GATES PASSED"
