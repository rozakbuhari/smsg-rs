#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$REPO_ROOT/site/public/wasm"
MAX_GZIP_BYTES=$((350 * 1024)) # 350 KiB gzipped budget

cd "$REPO_ROOT"

if ! rustup target list --installed | grep -qx 'wasm32-unknown-unknown'; then
  echo "error: rustup target 'wasm32-unknown-unknown' is not installed." >&2
  echo "       Run: rustup target add wasm32-unknown-unknown" >&2
  exit 1
fi

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "error: 'wasm-bindgen' CLI not found on PATH." >&2
  echo "       Run: cargo binstall -y wasm-bindgen-cli@0.2.130" >&2
  exit 1
fi

echo "==> Building smsg-wasm for wasm32-unknown-unknown (size-optimized release)..."
cargo build \
  -p smsg-wasm \
  --target wasm32-unknown-unknown \
  --release \
  --config 'profile.release.opt-level="z"' \
  --config 'profile.release.lto=true' \
  --config 'profile.release.codegen-units=1' \
  --config 'profile.release.panic="abort"' \
  --config 'profile.release.debug=false'

WASM_IN="$REPO_ROOT/target/wasm32-unknown-unknown/release/smsg_wasm.wasm"
mkdir -p "$OUT_DIR"
rm -f "$OUT_DIR"/smsg_wasm*

echo "==> Generating web ES module bindings into site/public/wasm/..."
wasm-bindgen \
  --target web \
  --out-dir "$OUT_DIR" \
  --out-name smsg_wasm \
  "$WASM_IN"

WASM_OUT="$OUT_DIR/smsg_wasm_bg.wasm"

if command -v wasm-opt >/dev/null 2>&1; then
  echo "==> Optimizing WASM binary with wasm-opt -Oz..."
  wasm-opt -Oz --strip-debug \
    --enable-bulk-memory \
    --enable-nontrapping-float-to-int \
    --enable-sign-ext \
    --enable-mutable-globals \
    --enable-reference-types \
    --enable-multivalue \
    -o "${WASM_OUT}.opt" \
    "$WASM_OUT"
  mv "${WASM_OUT}.opt" "$WASM_OUT"
else
  echo "note: 'wasm-opt' not found; skipping post-link binaryen optimization." >&2
fi

RAW_BYTES=$(wc -c < "$WASM_OUT")
GZIP_BYTES=$(gzip -9 -c "$WASM_OUT" | wc -c)

RAW_KB=$(awk "BEGIN { printf \"%.1f\", $RAW_BYTES / 1024 }")
GZIP_KB=$(awk "BEGIN { printf \"%.1f\", $GZIP_BYTES / 1024 }")

echo ""
echo "==> WASM Bundle Summary ($OUT_DIR):"
echo "    Raw:    ${RAW_BYTES} bytes (${RAW_KB} KiB)"
echo "    Gzip:   ${GZIP_BYTES} bytes (${GZIP_KB} KiB) [budget: < 350 KiB]"

if command -v brotli >/dev/null 2>&1; then
  BROTLI_BYTES=$(brotli -q 11 -c "$WASM_OUT" | wc -c)
  BROTLI_KB=$(awk "BEGIN { printf \"%.1f\", $BROTLI_BYTES / 1024 }")
  echo "    Brotli: ${BROTLI_BYTES} bytes (${BROTLI_KB} KiB)"
fi

if (( GZIP_BYTES >= MAX_GZIP_BYTES )); then
  echo "error: gzipped WASM size (${GZIP_KB} KiB) exceeds 350 KiB budget!" >&2
  exit 1
fi

echo "==> PASS: WASM bundle generated and verified under 350 KiB gzipped."
