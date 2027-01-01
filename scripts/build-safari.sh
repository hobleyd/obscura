#!/bin/bash
# Puts the browser's half of the Safari extension in the folder given. The rest
# is in the Mac app: scripts/build-ios.sh mac
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$1
rm -rf "$OUT"
mkdir -p "$OUT/icons"
cp extension/src/{safari,sender,fill,offer}.js "$OUT/"
cp extension/icons/{16,32,48,128}.png "$OUT/icons/"
VERSION=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
python3 - "$VERSION" > "$OUT/manifest.json" <<'PY'
import json, sys
json.dump({**json.load(open("extension/safari.json")), "version": sys.argv[1]}, sys.stdout, indent=2)
PY
