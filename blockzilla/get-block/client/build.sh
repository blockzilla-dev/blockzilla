#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WASM_DIR="${SCRIPT_DIR}/wasm"
DIST_DIR="${SCRIPT_DIR}/dist"
OUT_WASM="${DIST_DIR}/get_block_client.wasm"

mkdir -p "${DIST_DIR}"

# Build standalone WASM SIMD128 client decoder (no ed25519-dalek, no worker runtime).
RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+simd128" \
  cargo build \
    --manifest-path "${WASM_DIR}/Cargo.toml" \
    --target wasm32-unknown-unknown \
    --release

BUILT="${WASM_DIR}/target/wasm32-unknown-unknown/release/blockzilla_get_block_client_wasm.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -O3 --enable-simd --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
    "${BUILT}" -o "${OUT_WASM}"
else
  cp "${BUILT}" "${OUT_WASM}"
fi

RAW_BYTES="$(wc -c < "${OUT_WASM}" | tr -d ' ')"
GZIP_BYTES="$(gzip -c -9 "${OUT_WASM}" | wc -c | tr -d ' ')"
echo "Built ${OUT_WASM} (${RAW_BYTES} bytes raw, ${GZIP_BYTES} bytes gzip)"
