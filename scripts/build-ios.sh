#!/bin/bash
# Makes apple/Obscura.xcodeproj and the Rust library it needs. On a Mac, with
# Xcode, rustup and XcodeGen (brew install xcodegen). `sim` builds only for the
# simulator, which is quicker, and `mac` only for the Mac app. Each replaces the last.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=apple/Generated
case ${1:-} in
  sim) TARGETS="aarch64-apple-ios-sim" ;;
  mac) TARGETS="aarch64-apple-darwin" ;;
  *) TARGETS="aarch64-apple-ios-sim aarch64-apple-ios" ;;
esac
export IPHONEOS_DEPLOYMENT_TARGET=26.2 MACOSX_DEPLOYMENT_TARGET=26.2

rustup target add $TARGETS
rm -rf "$OUT"
./scripts/swift-bindings.sh "$OUT"
mkdir -p "$OUT/headers"
mv "$OUT/ObscuraCoreFFI.h" "$OUT/headers/"
mv "$OUT/ObscuraCoreFFI.modulemap" "$OUT/headers/module.modulemap"
LIBS=()
for target in $TARGETS; do
  cargo build --locked --release -p obscura-ffi --lib --target "$target"
  LIBS+=(-library "target/$target/release/libobscura_ffi.a" -headers "$OUT/headers")
done
xcodebuild -create-xcframework "${LIBS[@]}" -output "$OUT/ObscuraCoreFFI.xcframework"
./scripts/build-safari.sh "$OUT/Safari"
(cd apple && xcodegen generate --quiet)
echo "Now open apple/Obscura.xcodeproj, or see the README to install from here."
