# Independent validation data

This directory is for externally acquired CloudTrail or cloud-audit data. It is
ignored by Git and is never downloaded or redistributed as part of the default
offline demo.

Do not place external data here until its source licence is understood.
Prefer data with an independent malicious/benign label method.

## Required manifest

Create a JSON manifest such as:

```json
{
  "name": "Example independent CloudTrail validation",
  "source": "Dataset or organisation name",
  "license": "Exact licence identifier or terms",
  "collection_period": "Start and end dates",
  "label_method": "How malicious and benign labels were established",
  "label_scope": "Which events, campaigns, tenants, or accounts were reviewed",
  "known_limitations": "Potential blind spots, class imbalance, or missing labels"
}
```

The first six fields are required. `known_limitations` is strongly recommended.

## Optional labels

Provide one JSON object per line:

```json
{"event_id":"...", "label":"malicious", "label_source":"independent-purple-team"}
{"event_id":"...", "label":"benign", "label_source":"analyst-disposition"}
{"event_id":"...", "label":"unknown", "label_source":"pending-review"}
```

Allowed labels are `malicious`, `benign`, and `unknown`. Unknown labels remain
unlabelled and cannot contribute to TP/FP precision.

Duplicate event IDs and unsupported confidence values are rejected. Optional
`label_confidence` values are `low`, `medium`, or `high`. The validation report
states label coverage, labels that do not match corpus event IDs, event-level
precision/recall, false negatives, Wilson intervals, missing-label precision
bounds, and an illustrative base-rate sensitivity table. The base-rate table
assumes sensitivity and specificity remain fixed; it is not a forecast.

## Run

```bash
.venv/bin/python -m das.cli validate \
  --data data/external/<dataset> \
  --manifest data/external/<manifest>.json \
  --labels data/external/<labels>.jsonl \
  --rules-dir rules/cloudtrail \
  --rules-meta rules/cloudtrail/rules_meta.yml \
  --output out/validation.json
```

Running this command does not replace independent validation. It only executes
the project rules and reports labelled outcomes with the dataset provenance
attached.
