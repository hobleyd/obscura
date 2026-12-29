#!/bin/bash
# Builds the web app into target/web, for OBSCURA_WEB_DIR. It is the
# extension's popup, with web/ in place of the parts that need an extension.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=target/web
rm -rf "$OUT"
mkdir -p "$OUT"
cp extension/src/{core,popup,ui}.js extension/src/style.css web/{host,platform,sw}.js web/app.webmanifest "$OUT/"
cp -r extension/icons "$OUT/"
sed 's|</title>|</title>\n    <link rel="manifest" href="app.webmanifest" />|' extension/src/popup.html > "$OUT/index.html"
./scripts/build-wasm.sh "$OUT/wasm"
python3 - "$OUT" <<'PY'
import hashlib, json, pathlib, sys
out = pathlib.Path(sys.argv[1])
worker = out / "sw.js"
files = sorted(p for p in out.rglob("*") if p.is_file() and p != worker)
version = hashlib.sha256(b"".join(p.read_bytes() for p in files)).hexdigest()[:16]
names = ["/"] + ["/" + str(p.relative_to(out)) for p in files if p.name != "index.html"]
text = worker.read_text().replace("obscura-VERSION", f"obscura-{version}").replace("[/* FILES */]", json.dumps(names))
assert version in text and names[-1] in text
worker.write_text(text)
PY
