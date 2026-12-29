#!/bin/bash
# Builds the extension for each browser into target/extension/<browser>, and
# zips it for its store. No npm: the only tools are cargo and wasm-bindgen.
set -euo pipefail
cd "$(dirname "$0")/.."
WANT=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' crates/obscura-wasm/Cargo.toml)
if [ "$(wasm-bindgen --version 2>/dev/null)" != "wasm-bindgen $WANT" ]; then
  echo "run: cargo install --locked wasm-bindgen-cli --version $WANT" >&2
  exit 1
fi
OUT=target/extension
cargo build --quiet --locked --profile wasm -p obscura-wasm --target wasm32-unknown-unknown
rm -rf "$OUT"
mkdir -p "$OUT/wasm"
wasm-bindgen --target web --no-typescript --out-name obscura --out-dir "$OUT/wasm" \
  target/wasm32-unknown-unknown/wasm/obscura_wasm.wasm

VERSION=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
for browser in firefox chrome edge; do
  dir=$OUT/$browser
  mkdir -p "$dir"
  cp -r extension/src/. extension/icons "$OUT/wasm" LICENSE "$dir/"
  python3 - "$browser" "$VERSION" > "$dir/manifest.json" <<'PY'
import json, sys
browser, version = sys.argv[1:]
m = json.load(open("extension/manifest.json"))
m["version"] = version
if browser == "firefox":
    m["background"] = {"scripts": ["background.js"], "type": "module"}
    m["browser_specific_settings"] = {"gecko": {
        "id": "{bc01ae2e-de8d-46c7-8395-8c7f7d214a09}",
        "strict_min_version": "140.0",
        # What the person's own server receives, encrypted. Nobody else gets anything.
        "data_collection_permissions": {"required": ["authenticationInfo"]},
    }}
else:
    m["background"] = {"service_worker": "background.js", "type": "module"}
    m["minimum_chrome_version"] = "140"
json.dump(m, sys.stdout, indent=2)
PY
  (cd "$dir" && zip -qr -X "../obscura-$browser-$VERSION.zip" .)
done
ls -l "$OUT"/*.zip | awk '{print $5, $9}'
