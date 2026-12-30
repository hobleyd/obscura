#!/bin/bash
# Builds the extension for each browser into target/extension/<browser>, and
# zips it for its store. OBSCURA_BUILD adds a number to the version. No npm: the only tools are cargo and wasm-bindgen.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=target/extension
rm -rf "$OUT"
./scripts/build-wasm.sh "$OUT/wasm"

VERSION=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)${OBSCURA_BUILD:+.$OBSCURA_BUILD}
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
        # What the person's own server receives, encrypted, and the 5 digits of a new
        # master password's hash that Have I Been Pwned does.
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
