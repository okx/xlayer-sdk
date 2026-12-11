#!/bin/sh
# Builds the WebAssembly behind xlayer-pqc/ml-dsa into pqc/js/ml-dsa/pkg
# (wasm-bindgen "web" target; generated, not committed). Run via
# `npm run build:ml-dsa` in pqc/js, or directly.
#
# Requires Rust >= 1.94 with the wasm32-unknown-unknown target and
# wasm-bindgen-cli at exactly the version pinned in Cargo.toml:
#   rustup target add wasm32-unknown-unknown
#   cargo install wasm-bindgen-cli --version =0.2.130 --locked
# Set WASM_BINDGEN to use a binary that is not on PATH. wasm-opt (binaryen)
# is used when available.
set -eu

cd "$(dirname "$0")"
out=../../js/ml-dsa/pkg

WASM_BINDGEN="${WASM_BINDGEN:-wasm-bindgen}"
want=$(sed -n 's/^wasm-bindgen = "=\(.*\)"$/\1/p' Cargo.toml)
have=$("$WASM_BINDGEN" --version | awk '{print $2}')
if [ "$want" != "$have" ]; then
  echo "error: wasm-bindgen CLI $have does not match the crate version $want" >&2
  exit 1
fi

cargo build -p xlayer-ml-dsa-wasm --target wasm32-unknown-unknown --profile wasm-release
rm -rf "$out"
"$WASM_BINDGEN" --target web --out-dir "$out" --no-typescript \
  ../target/wasm32-unknown-unknown/wasm-release/xlayer_ml_dsa_wasm.wasm

if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -O3 --enable-bulk-memory --enable-nontrapping-float-to-int \
    -o "$out/xlayer_ml_dsa_wasm_bg.wasm" "$out/xlayer_ml_dsa_wasm_bg.wasm"
fi
echo "built pqc/js/ml-dsa/pkg ($(wc -c < "$out/xlayer_ml_dsa_wasm_bg.wasm") bytes of wasm)"
