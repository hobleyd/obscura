#!/bin/bash
# Writes the Swift side of crates/obscura-ffi into the folder given, from a
# library built for this machine.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$1
cargo build --quiet --locked -p obscura-ffi --features bindgen
case $(uname) in Darwin) LIB=target/debug/libobscura_ffi.dylib ;; *) LIB=target/debug/libobscura_ffi.so ;; esac
mkdir -p "$OUT"
target/debug/uniffi-bindgen generate --library "$LIB" --language swift --no-format --out-dir "$OUT"
