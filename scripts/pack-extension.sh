#!/usr/bin/env bash
# Builds the browser extension zip for the Chrome Web Store / Edge Add-ons (private or unlisted
# publishing) from extension/, without tests and docs. Usage: bash scripts/pack-extension.sh
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/build-engine-wasm.sh # the offline check's rule engine
version=$(python3 -c 'import json;print(json.load(open("extension/manifest.json"))["version"])')
out="dist/persona-guard-extension-${version}.zip"
mkdir -p dist
rm -f "$out"
python3 - "$out" <<'PY'
import os, sys, zipfile
out = sys.argv[1]
skip_dirs = {"test"}
skip_files = {"README.md", "README.en.md"}
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk("extension"):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        for f in sorted(files):
            if f in skip_files or f.endswith((".pem", ".crx", ".zip")):
                continue
            path = os.path.join(root, f)
            z.write(path, os.path.relpath(path, "extension"))
print(out)
PY
python3 -m zipfile -l "$out" | sed 's/^/  /'
