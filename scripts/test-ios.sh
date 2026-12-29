#!/bin/bash
# The app and its AutoFill extension in a simulator, with a real server and a
# website that checks passkeys. After: scripts/build-ios.sh sim
# Needs python3 with `cryptography`. Results and pictures: target/ios.
set -euo pipefail
cd "$(dirname "$0")/.."
DEVICE=${DEVICE:-iPhone 17}
OUT=$PWD/target/ios
rm -rf "$OUT"
mkdir -p "$OUT"
cargo build --quiet --locked -p obscura-server

DIR=$(mktemp -d)
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
PORT=$(port)
SITE=$(port)
export OBSCURA_ORIGIN=http://127.0.0.1:$PORT OBSCURA_LISTEN=127.0.0.1:$PORT OBSCURA_DB=$DIR/o.db OBSCURA_KEY_FILE=$DIR/key
python3 -c 'import secrets; print(secrets.token_hex(32))' > "$DIR/key"
target/debug/obscura-server > "$OUT/server.log" 2>&1 &
python3 apple/UITests/site.py "$SITE" > "$OUT/site.log" 2>&1 &
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$DIR"' EXIT
for _ in $(seq 50); do target/debug/obscura-server healthcheck 2>/dev/null && break; sleep 0.1; done

SIM=$(xcrun simctl create "Obscura test" "$DEVICE")
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$DIR"; xcrun simctl delete "$SIM"' EXIT
xcrun simctl boot "$SIM"
xcrun simctl bootstatus "$SIM" -b > /dev/null
# A face to recognise, and one that keeps turning up.
xcrun simctl spawn "$SIM" notifyutil -s com.apple.BiometricKit.enrollmentChanged 1
xcrun simctl spawn "$SIM" notifyutil -p com.apple.BiometricKit.enrollmentChanged
while sleep 2; do xcrun simctl spawn "$SIM" notifyutil -p com.apple.BiometricKit_Sim.pearl.match || true; done > /dev/null 2>&1 &

STATUS=0
TEST_RUNNER_SERVER=$OBSCURA_ORIGIN TEST_RUNNER_SITE=http://localhost:$SITE \
  TEST_RUNNER_INVITE=$(target/debug/obscura-server invite Test) \
  xcodebuild test -quiet -project apple/Obscura.xcodeproj -scheme Obscura -destination "id=$SIM" \
  -derivedDataPath target/xcode -resultBundlePath "$OUT/result.xcresult" CODE_SIGN_IDENTITY=- || STATUS=$?
xcrun xcresulttool export attachments --path "$OUT/result.xcresult" --output-path "$OUT/pictures" > /dev/null || true
xcrun xcresulttool get test-results tests --path "$OUT/result.xcresult" | grep -E '"name" : ".*(failed|XCT|error|Failed)' || true
target/debug/obscura-server accounts || true
exit $STATUS
