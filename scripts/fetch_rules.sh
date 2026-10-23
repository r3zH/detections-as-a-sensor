#!/usr/bin/env bash
# OPTIONAL: fetch the community Sigma CloudTrail ruleset to run the pipeline
# against real, community-maintained rules instead of the bundled examples.
# Not required - the project runs fully offline with the rules in rules/cloudtrail/.
# The fetched rules carry their own license (Detection Rule License) and are
# written to rules/sigmahq/ which is git-ignored (never committed here).
set -euo pipefail

DEST="$(cd "$(dirname "$0")/.." && pwd)/rules/sigmahq"
URL_API="https://api.github.com/repos/SigmaHQ/sigma/contents/rules/cloud/aws/cloudtrail"

mkdir -p "$DEST"
echo "Fetching SigmaHQ CloudTrail rules into $DEST ..."
if ! command -v curl >/dev/null; then echo "curl not found"; exit 1; fi

if ! curl -fsSL "$URL_API" -o /tmp/das_sigma_index.json; then
    echo "Could not reach GitHub (offline?). Skipping - the bundled rules still work." >&2
    exit 0
fi

python3 - "$DEST" <<'PY'
import json, sys, urllib.request
dest = sys.argv[1]
items = json.load(open("/tmp/das_sigma_index.json"))
n = 0
for it in items:
    if it.get("name", "").endswith(".yml") and it.get("download_url"):
        try:
            data = urllib.request.urlopen(it["download_url"], timeout=15).read()
            open(f"{dest}/{it['name']}", "wb").write(data)
            n += 1
        except Exception as e:
            print(f"skip {it['name']}: {e}", file=sys.stderr)
print(f"fetched {n} rules")
PY
echo "Done. Point the evaluator at rules/sigmahq/ to use them (see README)."
