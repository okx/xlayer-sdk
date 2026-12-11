#!/bin/sh
# Cross-verifies the JS and Rust SLH-DSA-SHA2-128s SDKs in both directions.
#
#   1. committed fixed vectors: Rust checks ../vectors/js.json, JS checks ../vectors/rust.json
#   2. fresh random keys/messages: Rust generates -> JS checks, JS generates -> Rust checks
#
# Usage (from anywhere): sh slh-dsa/scripts/cross-verify.sh
# Requires cargo and node >= 20.19 with `npm ci` already run in slh-dsa/js.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
# Random vectors hold throwaway TEST-ONLY secret keys; always remove them.
trap 'rm -rf "$WORK"' EXIT INT TERM

echo "==> [1/4] Rust checks committed JS vectors"
(cd "$ROOT/rust" && cargo test --release --quiet --test js_vectors)

echo "==> [2/4] JS checks committed Rust vectors"
(cd "$ROOT/js" && node --test test/cross-rust.test.js)

echo "==> [3/4] Rust generates random vectors, JS checks them"
(cd "$ROOT/rust" && cargo run --release --quiet --example cross_vectors -- --random "$WORK/rust.json")
(cd "$ROOT/js" && SLH_DSA_CROSS_VECTORS="$WORK/rust.json" node --test test/cross-rust.test.js)

echo "==> [4/4] JS generates random vectors, Rust checks them"
(cd "$ROOT/js" && node scripts/gen-vectors.mjs --random "$WORK/js.json")
(cd "$ROOT/rust" && SLH_DSA_CROSS_VECTORS="$WORK/js.json" cargo test --release --quiet --test js_vectors)

echo "==> JS and Rust SDKs agree"
