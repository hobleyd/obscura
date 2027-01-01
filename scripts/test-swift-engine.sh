#!/bin/bash
# Builds what the iOS app and its AutoFill extension share, and runs
# apple/EngineTests against a real server. Needs swiftc; works on Linux too.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=target/swift
./scripts/swift-bindings.sh "$OUT"
cargo build --quiet --locked -p obscura-server
cp "$OUT/ObscuraCoreFFI.modulemap" "$OUT/module.modulemap"
[ "$(uname)" = Darwin ] || sed -i '/use "/d' "$OUT/module.modulemap"
SOURCES=(apple/Shared/{Models,Server,Keeper,Offers}.swift apple/EngineTests/main.swift)
[ "$(uname)" != Darwin ] || SOURCES+=(apple/Door/Door.swift)
swiftc -swift-version 6 -module-name Engine -o "$OUT/engine-tests" -I "$OUT" \
  "$OUT/ObscuraCore.swift" "${SOURCES[@]}" \
  -L target/debug -lobscura_ffi -Xlinker -rpath -Xlinker "$PWD/target/debug"

DIR=$(mktemp -d)
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export OBSCURA_ORIGIN=http://127.0.0.1:$PORT OBSCURA_LISTEN=127.0.0.1:$PORT OBSCURA_DB=$DIR/o.db OBSCURA_KEY_FILE=$DIR/key
python3 -c 'import secrets; print(secrets.token_hex(32))' > "$DIR/key"
target/debug/obscura-server > "$DIR/log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; rm -rf "$DIR"' EXIT
for _ in $(seq 50); do target/debug/obscura-server healthcheck 2>/dev/null && break; sleep 0.1; done
"$OUT/engine-tests" "$OBSCURA_ORIGIN" "$(target/debug/obscura-server invite Test)" "$DIR" $SERVER
