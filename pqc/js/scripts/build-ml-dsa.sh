#!/bin/sh
# Builds ml-dsa/pkg, the WebAssembly behind xlayer-pqc/ml-dsa, from the Rust
# SDK in ../rust/ml-dsa (its `wasm` feature; wasm-bindgen "web" target).
# Generated, not committed. Run via `npm run build:ml-dsa`.
#
# Requires Rust >= 1.94 with the wasm32-unknown-unknown target and
# wasm-bindgen-cli at exactly the version pinned in ../rust/ml-dsa/Cargo.toml:
#   rustup target add wasm32-unknown-unknown
#   cargo install wasm-bindgen-cli --version =0.2.130 --locked
# Set WASM_BINDGEN to use a binary that is not on PATH. wasm-opt (binaryen)
# is used when available.
set -eu

js=$(cd "$(dirname "$0")/.." && pwd)
rust="$js/../rust"
out="$js/ml-dsa/pkg"

WASM_BINDGEN="${WASM_BINDGEN:-wasm-bindgen}"
want=$(sed -n 's/^wasm-bindgen = { version = "=\([^"]*\)".*/\1/p' "$rust/ml-dsa/Cargo.toml")
have=$("$WASM_BINDGEN" --version | awk '{print $2}')
if [ "$want" != "$have" ]; then
  echo "error: wasm-bindgen CLI $have does not match the crate version $want" >&2
  exit 1
fi

# cdylib + LTO only for this build; the crate and workspace settings are unchanged.
(cd "$rust" && cargo rustc -p xlayer-ml-dsa --lib --release --features wasm \
  --target wasm32-unknown-unknown --crate-type cdylib \
  --config profile.release.lto=true --config profile.release.codegen-units=1)
rm -rf "$out"
"$WASM_BINDGEN" --target web --out-dir "$out" --no-typescript \
  "$rust/target/wasm32-unknown-unknown/release/xlayer_ml_dsa.wasm"

if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -O3 --enable-bulk-memory --enable-nontrapping-float-to-int \
    -o "$out/xlayer_ml_dsa_bg.wasm" "$out/xlayer_ml_dsa_bg.wasm"
fi
echo "built ml-dsa/pkg ($(wc -c < "$out/xlayer_ml_dsa_bg.wasm") bytes of wasm)"
