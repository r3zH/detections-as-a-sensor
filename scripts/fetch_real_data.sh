#!/usr/bin/env bash
# OPTIONAL: pointers to real, openly-licensed CloudTrail datasets you can run the
# same pipeline over (see das/dataset/loaders.py). Nothing here is required or
# committed; all downloads are user-initiated and may be offline. The pipeline's
# default, reproducible path uses only the synthetic corpus in data/corpus/.
set -uo pipefail
DEST="$(cd "$(dirname "$0")/.." && pwd)/data/external"
mkdir -p "$DEST"

cat <<'EOF'
Optional real CloudTrail datasets (fetch yourself; mind each license):

  * OTRF / Security-Datasets (MIT) - small AWS attack datasets:
      https://github.com/OTRF/Security-Datasets/tree/master/datasets/atomic/aws
  * TrailDiscover (CC-BY-4.0) - one redacted CloudTrail record per API:
      https://github.com/adanalvarez/TrailDiscover

Note: some public datasets (e.g. large real-world CloudTrail archives) carry no
clear license - link to them, do not redistribute. Stratus Red Team can generate
real CloudTrail in your OWN AWS account (Apache-2.0); it needs live credentials
and is not an offline dataset.

Once you have a file or directory of CloudTrail JSON/JSONL, run it through:
    from das.dataset.loaders import load_cloudtrail_path
    from das.detect.outcomes import run_detection
    records = load_cloudtrail_path("data/external/<your_file>")
    outcomes = run_detection(records, labels=None)   # unlabelled -> no TP/FP
EOF

if command -v curl >/dev/null; then
  echo
  echo "Attempting optional OTRF sample download (skips silently if offline)..."
  curl -fsSL --max-time 20 \
    "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/aws/collection/ec2_proxy_s3_exfiltration.zip" \
    -o "$DEST/ec2_proxy_s3_exfiltration.zip" \
    && echo "Saved to $DEST/ec2_proxy_s3_exfiltration.zip (MIT - keep attribution)" \
    || echo "Offline or unavailable - skipped (expected; not required)."
fi
