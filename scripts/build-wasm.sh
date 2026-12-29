#!/bin/bash
# Builds the Rust core for browsers into the folder given.
set -euo pipefail
cd "$(dirname "$0")/.."
WANT=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' crates/obscura-wasm/Cargo.toml)
if [ "$(wasm-bindgen --version 2>/dev/null)" != "wasm-bindgen $WANT" ]; then
  echo "run: cargo install --locked wasm-bindgen-cli --version $WANT" >&2
  exit 1
fi
cargo build --quiet --locked --profile wasm -p obscura-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-name obscura --out-dir "$1" \
  target/wasm32-unknown-unknown/wasm/obscura_wasm.wasm
