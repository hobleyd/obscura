#!/bin/bash
# The Rust libraries for Android and their Kotlin side, into target/android, then
# the app. Usage: build-android.sh [gradle task...] (default assembleDebug)
# Needs the Android SDK with NDK 28.2.13676358, and Java 17 or later.
set -euo pipefail
cd "$(dirname "$0")/.."
export ANDROID_HOME=${ANDROID_HOME:-$HOME/Android/Sdk}
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/28.2.13676358
BIN=$(echo "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin)
OUT=$PWD/target/android

rustup target add aarch64-linux-android x86_64-linux-android 2> /dev/null
for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
    TARGET=${pair%:*} ABI=${pair#*:}
    NAME=${TARGET//-/_}
    export "CARGO_TARGET_${NAME^^}_LINKER=$BIN/${TARGET}35-clang" "CC_$NAME=$BIN/${TARGET}35-clang" "AR_$NAME=$BIN/llvm-ar"
    cargo build --quiet --locked --release -p obscura-ffi --lib --target "$TARGET"
    mkdir -p "$OUT/jniLibs/$ABI"
    "$BIN/llvm-strip" -o "$OUT/jniLibs/$ABI/libobscura_ffi.so" "target/$TARGET/release/libobscura_ffi.so"
done

cargo build --quiet --locked -p obscura-ffi --features bindgen
case $(uname) in Darwin) LIB=target/debug/libobscura_ffi.dylib ;; *) LIB=target/debug/libobscura_ffi.so ;; esac
rm -rf "$OUT/kotlin"
target/debug/uniffi-bindgen generate --library "$LIB" --language kotlin --no-format --out-dir "$OUT/kotlin"

cd android
./gradlew --console=plain -q "${@:-assembleDebug}"
