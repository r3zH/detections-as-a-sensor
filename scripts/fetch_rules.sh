#!/usr/bin/env bash
# OPTIONAL: fetch the community Sigma CloudTrail ruleset to run the pipeline
# against real, community-maintained rules instead of the bundled examples.
# Not required - the project runs fully offline with the rules in rules/cloudtrail/.
# The fetched rules carry their own license (Detection Rule License) and are
# written to rules/sigmahq/ which is git-ignored (never committed here).
set -euo pipefail

DEST="$(cd "$(dirname "$0")/.." && pwd)/rules/sigmahq"
URL_API="https://api.github.com/repos/SigmaHQ/sigma/contents/rules/cloud/aws/cloudtrail"
RAW_PREFIX="https://raw.githubusercontent.com/SigmaHQ/sigma/"

mkdir -p "$DEST"
echo "Fetching SigmaHQ CloudTrail rules into $DEST ..."
if ! command -v curl >/dev/null; then echo "curl not found"; exit 1; fi

TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/das-sigma.XXXXXX")"
trap 'rm -rf "$TEMP_DIR"' EXIT
INDEX="$TEMP_DIR/index.json"

if ! curl -fsSL --max-time 30 "$URL_API" -o "$INDEX"; then
    echo "Could not reach GitHub (offline?). Skipping - the bundled rules still work." >&2
    exit 0
fi

python3 - "$DEST" "$INDEX" "$RAW_PREFIX" <<'PY'
import json
import sys
import urllib.request
from pathlib import Path

dest = Path(sys.argv[1])
index_path = Path(sys.argv[2])
raw_prefix = sys.argv[3]
with index_path.open() as stream:
    items = json.load(stream)
if not isinstance(items, list):
    raise SystemExit("Unexpected SigmaHQ API response; expected a list of files")
n = 0
for it in items:
    if not isinstance(it, dict):
        raise SystemExit("Unexpected SigmaHQ API file entry")
    name = it.get("name", "")
    url = it.get("download_url", "")
    if (isinstance(name, str) and name.endswith(".yml")
            and Path(name).name == name and "/" not in name and "\\" not in name
            and isinstance(url, str)
            and url.startswith(raw_prefix)):
        try:
            with urllib.request.urlopen(url, timeout=15) as response:
                data = response.read()
            (dest / name).write_bytes(data)
            n += 1
        except Exception as e:
            print(f"skip {name}: {e}", file=sys.stderr)
if n == 0:
    raise SystemExit("No SigmaHQ rules were fetched")
print(f"fetched {n} rules")
PY
echo "Done. Point the evaluator at rules/sigmahq/ to use them (see README)."
