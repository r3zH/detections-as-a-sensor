# Detections as a Sensor

Run the intelligence cycle **backwards**. Instead of consuming threat intel to build
detections, mine your detection pipeline's **outcomes** — what fired, what missed,
what decayed, what only ever false-positived — to *produce* intelligence.

This is the reference implementation for the FIRST CTI talk *"Detections as a Sensor:
Turning Your SOC's Detection Pipeline Into a CTI Source."* It runs entirely offline on
synthetic, vendor-neutral data, so anyone can reproduce it.

```
synthetic CloudTrail  →  Sigma evaluation  →  detection outcomes  →  five intel products
```

## Why this exists

Every detection talk goes one way: intel → rule. This goes the other way. A running
detection pipeline is itself a sensor: its outcomes describe what adversaries actually
do in *your* environment and where your visibility is thin. In the cloud that matters
more — assets are short-lived, so the alerts your pipeline produced are often the only
lasting record that anything happened.

## Quickstart

```bash
make setup     # create .venv and install deps (the only step that needs network)
make run       # offline end-to-end → out/report.md + out/products/*.json
make test      # run the test suite
```

No cloud account, no API key, no third-party download required.

## The five intel products (`das/analysis/`)

| # | Product | Question it answers |
|---|---------|---------------------|
| 1 | **Prevalence** (`prevalence.py`) | Which ATT&CK-Cloud techniques actually fire against my tenants? |
| 2 | **Campaign clustering** (`cooccurrence.py`) | Do the outcomes reconstruct a recurring attack pattern — without attribution? |
| 3 | **Source grading** (`source_grading.py`) | Which intel sources produced detections that hold up (TP) vs. noise (FP)? |
| 4 | **Gaps → PIRs** (`gaps.py`) | What's seen in malicious traffic but never truly detected? |
| 5 | **Drift** (`drift.py`) | Which rules quietly stopped firing, and what new activity is uncovered? |

A bounded, **optional** LLM step (`das/ai/`) drafts a one-paragraph campaign summary from
aggregated statistics. The default is deterministic and offline; see *AI step* below.

## What the demo shows

The synthetic corpus models the **"Opportunistic Credential Harvester"**: a relentless,
automated campaign (leaked key → enumerate → storage recon → exfil → resource abuse →
persistence) mixed with benign automation (CI/CD, IaC, autoscaling, admins). Because the
attack repeats, it hammers the pipeline — and that repetition is what makes the pipeline
readable as a sensor. A representative run produces:

- Identity-centric activity dominating true detections (~60%+);
- ~30 sessions reconstructed as one recurring harvester pattern;
- A clean source-grade spread (high-fidelity feeds graded A; a `GetCallerIdentity`/`Describe*`
  feed graded F; a feed whose rules collide with IaC graded D);
- A HIGH-priority PIR for an **uncovered** credential-theft technique seen in traffic;
- A **decayed** cryptomining rule (the attacker switched API mid-window) and novel
  uncovered activity (the actual `GetObject` exfil the recon rules miss).

See `out/report.md` after `make run`, or open the walkthrough:

```bash
make notebook   # notebooks/inverted_loop.ipynb
```

## How it works

- **Data** (`das/dataset/`): a deterministic (seeded) generator emits labeled CloudTrail
  records. Account IDs are test-only; all IPs are from RFC 5737 documentation ranges.
- **Detection** (`das/detect/`): a small, transparent evaluator reads standard **Sigma**
  YAML and matches it against raw CloudTrail JSON (fields are native CloudTrail keys, so no
  field mapping is needed). Each (rule, event) match becomes a dispositioned *outcome*
  (TP/FP via the ground-truth labels), enriched with the rule's intel **source** and
  **ATT&CK** mapping from `rules/cloudtrail/rules_meta.yml`.
- **Analysis** (`das/analysis/`): the five products above, assembled by `products.py`.
- **Report** (`das/report/`): renders `out/report.md`.

## Vendor neutrality

A hard requirement. The method is **cloud-provider-agnostic** — AWS CloudTrail is only the
worked substrate; it applies equally to Azure Activity logs and GCP Audit logs (Sigma has
rules for all). The core depends only on the community Sigma standard and our own synthetic
data; intel sources are neutral (`Feed-A/B/C`, `Internal-PurpleTeam`, `OSINT`); no commercial
product is required or endorsed. `make neutrality-check` fails the build if a brand name
leaks into the core path.

## AI step (optional, generic)

The campaign summary uses a generic interface (`das/ai/summarize.py`) with a **deterministic,
offline default** — the project runs fully without any LLM. To plug one in, implement
`.summarize(facts) -> str` (`das/ai/llm_adapter.py` includes one example). The summarizer only
ever receives aggregated statistics, and its output is validated so it cannot introduce ATT&CK
IDs or indicators absent from the data.

## Optional extras (not required, offline-safe)

- `scripts/fetch_rules.sh` — pull the community SigmaHQ CloudTrail ruleset to run against real
  rules (written to the git-ignored `rules/sigmahq/`).
- `scripts/fetch_real_data.sh` — pointers to openly-licensed real CloudTrail datasets, plus
  `das/dataset/loaders.py` to run the pipeline over them.

## License

Code: MIT (`LICENSE`). No third-party data or rules are bundled; see `THIRD_PARTY_NOTICES.md`.
