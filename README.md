# Obscura

A self-hosted password manager for passwords, one-time codes and passkeys.
Everything is encrypted on your devices; the server only ever holds ciphertext.

> **Not ready to use.** The server, web app and browser extensions work, but are new;
> the phone apps haven't been used on real phones. Nobody independent has reviewed it. Keep your current password manager.

## Status

| Part | State |
| --- | --- |
| Core: encryption, vault format, site and app matching, TOTP, passkeys | written and tested, unreviewed |
| Importers: Bitwarden, 2FAS | written, not yet tried on real exports |
| Server (Docker) | written and tested, unreviewed |
| Extensions: Firefox, Chrome, Edge | written and tested, unreviewed; not in the stores |
| Web app | written and tested, unreviewed |
| iPhone and iPad: app and AutoFill | written, tested in the simulator only |
| macOS app, with AutoFill and an extension for Safari | written, tested without AutoFill or Safari |
| Android | written, tested in the emulator only (Android 16) |
| Sharing between family members | planned |

## Layout

- `crates/obscura-core`: everything clients must agree on. Builds for Linux, iOS, Android and WebAssembly.
  `src/words.txt` is the EFF's [long word list](https://www.eff.org/dice), under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
- `crates/obscura-import`: reads exports on the device, including password-protected ones.
- `crates/obscura-client`: a signed-in device: its saved copy, unsent changes and syncing. `crates/obscura-wasm` offers it to browsers and `crates/obscura-ffi` to phones.
- `extension`: the browser extensions.
- `android`: the Android app.
- `web`: what the web app has in place of the extension's browser-only parts.
- `apple`: the iPhone and Mac apps. `Shared` is common to them and their AutoFill extensions; `Mac` is the Mac's own.
- `crates/obscura-server`: the server. `compose.example.yml` shows how to run it.
- [`docs/security.md`](docs/security.md): the threat model, the design and its known limits. Read this first.

## Building

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
docker build -t obscura . && ./scripts/test-image.sh obscura
```

## Browser extensions

```bash
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.131
./scripts/build-extension.sh
```

- **Firefox** 140 or later: open `about:debugging#/runtime/this-firefox`, choose
  "Load Temporary Add-on" and pick `target/extension/firefox/manifest.json`. It
  goes when Firefox closes, taking its data with it. To keep it, have Mozilla sign
  it, which is free and doesn't list it in their store: commit, run
  `scripts/sign-firefox.py`, and open the `.xpi` it makes in Firefox. The first
  time, it asks for an [API key](https://addons.mozilla.org/developers/addon/api/key/).
  It doesn't update itself: sign and open each new version.
- **Chrome** and **Edge** 140 or later: open `chrome://extensions` or
  `edge://extensions`, turn on developer mode, choose "Load unpacked" and pick
  `target/extension/chrome` or `target/extension/edge`. It stays.

On the server, `obscura-server invite <name>` makes the invitation a new account
needs. To test in a real browser: `cargo build -p obscura-server`, then
`extension/tests/flow.py firefox` (or `chrome`, `edge`).

## Web app

The server's image includes it, at the server's own address. It's the weakest
client, since the server supplies its code ([why](docs/security.md#web-app)): use
it when you can't use an extension or the phone app. To turn it off, set
`OBSCURA_WEB_DIR` to an empty value. To test it: `scripts/build-web.sh`, then
`web/test.py firefox` (or `chrome`, `edge`).

## iPhone app

Needs iOS 26.2 or later, a Mac with Xcode, and a paid Apple developer account:
Apple doesn't allow AutoFill with a free one.

```bash
brew install xcodegen
echo 'DEVELOPMENT_TEAM = ABCDE12345' > apple/Local.xcconfig   # your team id
echo 'OBSCURA_ID = com.example.obscura' >> apple/Local.xcconfig # unless it's your app
./scripts/build-ios.sh
xcodebuild -project apple/Obscura.xcodeproj -scheme Obscura -configuration Release \
  -destination generic/platform=iOS -derivedDataPath target/xcode -allowProvisioningUpdates build
xcrun devicectl list devices
xcrun devicectl device install app --device <device-id> \
  target/xcode/Build/Products/Release-iphoneos/Obscura.app
```

Installing again this way keeps the app's data. Then turn on AutoFill in the
app's settings.

`scripts/test-swift-engine.sh` tests what the app and its extension share, on a
Mac or Linux. `scripts/build-ios.sh sim && scripts/test-ios.sh` runs the app in a
simulator, down to making and using a passkey in Safari.

## Mac app

Needs macOS 26.2 or later on Apple silicon, and the same as the iPhone app to
build: Xcode, XcodeGen, `apple/Local.xcconfig` and a paid developer account.

```bash
./scripts/build-ios.sh mac
xcodebuild -project apple/Obscura.xcodeproj -scheme ObscuraMac -configuration Release \
  -destination generic/platform=macOS -derivedDataPath target/xcode-mac \
  -allowProvisioningUpdates -allowProvisioningDeviceRegistration build
ditto target/xcode-mac/Build/Products/Release/Obscura.app /Applications/Obscura.app
```

Quit Obscura before installing over it; its data is kept. Then, in the app's
settings, turn on AutoFill, and in Safari's, the extension that puts an icon in
password boxes to make new ones. `scripts/test-mac.sh` tests the app, without
either, and `extension/tests/safari.py` the extension's half in Firefox.

## Android app

Needs Android 15 or later. To build it you need the Android SDK with NDK
28.2.13676358, Java 17 or later, and Rust:

```bash
scripts/build-android.sh                # a debug build, or give a Gradle task
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

For a release build, make a key once and keep it: updates must be signed by the
same one, or Android refuses them.

```bash
keytool -genkeypair -keystore ~/obscura.jks -alias obscura -keyalg EC -groupname secp256r1 -validity 10000
export OBSCURA_KEYSTORE=~/obscura.jks
read -rs OBSCURA_KEYSTORE_PASSWORD && export OBSCURA_KEYSTORE_PASSWORD   # the one you just chose
scripts/build-android.sh assembleRelease
adb install -r android/app/build/outputs/apk/release/app-release.apk
```

Then choose Obscura as the preferred service from the app's settings.
`android/test.py` runs it in an emulator, with passkeys and filling in Chrome.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting (the repository's Security
tab), not a public issue.

## Licence

GPL-3.0-only.
