#!/bin/bash
# The Mac app with a real server. After: scripts/build-ios.sh mac
# It tests a build without the keychain or AutoFill, which macOS only allows
# with a developer's signature. Results and pictures: target/mac.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$PWD/target/mac
rm -rf "$OUT"
mkdir -p "$OUT"
cargo build --quiet --locked -p obscura-server

DIR=$(mktemp -d)
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export OBSCURA_ORIGIN=http://127.0.0.1:$PORT OBSCURA_LISTEN=127.0.0.1:$PORT OBSCURA_DB=$DIR/o.db OBSCURA_KEY_FILE=$DIR/key
python3 -c 'import secrets; print(secrets.token_hex(32))' > "$DIR/key"
target/debug/obscura-server > "$OUT/server.log" 2>&1 &
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$DIR"' EXIT
for _ in $(seq 50); do target/debug/obscura-server healthcheck 2>/dev/null && break; sleep 0.1; done

STATUS=0
TEST_RUNNER_SERVER=$OBSCURA_ORIGIN TEST_RUNNER_INVITE=$(target/debug/obscura-server invite Test) \
  xcodebuild test -quiet -project apple/Obscura.xcodeproj -scheme ObscuraMac -destination "platform=macOS,arch=arm64" \
  -derivedDataPath target/xcode-mac -resultBundlePath "$OUT/result.xcresult" \
  -IDEBuildingContinueBuildingAfterErrors=YES CODE_SIGN_IDENTITY=- OBSCURA_TEST=OBSCURA_TEST OBSCURA_SUFFIX=-Test || STATUS=$?
if [ -d "$OUT/result.xcresult" ]; then
  xcrun xcresulttool export attachments --path "$OUT/result.xcresult" --output-path "$OUT/pictures" > /dev/null || true
  xcrun xcresulttool get test-results tests --path "$OUT/result.xcresult" | grep -B1 '"nodeType" : "Failure Message"' | grep '"name"' || true
fi
exit $STATUS
