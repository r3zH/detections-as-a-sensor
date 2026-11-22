# Detections as a Sensor

Run the intelligence cycle **backwards**. Instead of only consuming threat intel to build
detections, analyse pipeline **outcomes** — what matched, what did not match in the observed
corpus, what changed, and what was dispositioned — to produce local intelligence hypotheses.

This is the reference implementation for the FIRST CTI talk *"Detections as a Sensor:
Turning Your SOC's Detection Pipeline Into a CTI Source."* It runs entirely offline on
synthetic, vendor-neutral data, so anyone can reproduce it.

```
synthetic CloudTrail  →  Sigma evaluation  →  detection outcomes  →  five intel products
```

## Why this exists

Detection workflows often turn intel into rules. This explores the reverse direction. A running
detection pipeline is a partial sensor for activity visible to its telemetry and
rules: its outcomes can inform hypotheses about local activity and visibility
gaps. Cloud assets can be short-lived, making retained detection outcomes one
useful record among other telemetry and incident evidence.

## Quickstart

```bash
make setup     # create .venv and install core deps (network required)
make run       # offline end-to-end → out/report.md + out/products/*.json
make test      # run the test suite
```

After setup, the default run and tests are offline. No cloud account, API key,
or third-party dataset download is required.
The supported workflow is from a source checkout; this repository does not
currently publish or support an installed wheel/PyPI package.

## The five intel products (`das/analysis/`)

| # | Product | Question it answers |
|---|---------|---------------------|
| 1 | **Prevalence** (`prevalence.py`) | Which ATT&CK-Cloud techniques appear in the labelled detection outcomes? |
| 2 | **Behavioural session clustering** (`cooccurrence.py`) | Do observable identity/time sessions match a defined behavioural signature? |
| 3 | **Source-attributed precision** (`source_grading.py`) | How did rules attributed to a source perform in this corpus and period? |
| 4 | **Gaps → PIR candidates** (`gaps.py`) | Which generator-labelled malicious events in the fixture had no matching rule? |
| 5 | **Drift** (`drift.py`) | Which rules quietly stopped firing, and what new activity is uncovered? |

A bounded, **optional** LLM step (`das/ai/`) drafts a one-paragraph behavioural summary from
aggregated statistics. The default is deterministic and offline; see *AI step* below.

Prevalence distinguishes rule-event outcomes from unique events and reports Wilson
95% intervals. Source precision is local to the rules, environment, period, and
known labels; it is not an absolute rating of an intelligence provider. External
validation reports event-level precision/recall, false negatives, label coverage,
unknown-label bounds, and an illustrative base-rate sensitivity analysis.

## What the demo shows

The synthetic generator creates an illustrative **credential-abuse sequence**
(key validation → enumeration → storage activity → resource use → persistence)
mixed with benign automation (CI/CD, IaC, autoscaling, administrators). It is a
designed fixture, not a real campaign or a representative sample of cloud
activity. A seeded run produces:

- Identity-centric activity accounting for about 59% of true detections in this synthetic run;
- 30 observable synthetic sessions matching the planted behavioural signature;
- A spread of environment-specific source-attributed rule precision (including intentionally
  noisy rules);
- A heuristic HIGH-priority collection-gap candidate for a technique mapped to generator-labelled events;
- A rule-silence signal after the generator changes `RunInstances` to `CreateFleet`, plus
  unmatched generator-labelled `GetObject` events. These outputs do not establish the
  cause of silence or independently determine that data was exfiltrated.

See `out/report.md` after `make run`, or open the walkthrough:

```bash
make notebook   # notebooks/inverted_loop.ipynb
```

## How it works

- **Data** (`das/dataset/`): a deterministic (seeded) generator emits labeled CloudTrail
  records. Account IDs are test-only, access-key fields use conspicuously synthetic
  `SYNTHETICKEY` identifiers, and all IPs are from RFC 5737 documentation ranges.
- **Detection** (`das/detect/`): a small, transparent evaluator reads the bundled
  **Sigma-compatible demonstration rules** and matches supported fields/modifiers against raw
  CloudTrail JSON. It is not a full Sigma engine. Each (rule, event) match becomes a dispositioned
  *outcome* (TP/FP via generator-assigned labels), enriched with the rule's fictional provenance
  source and **ATT&CK** mapping from `rules/cloudtrail/rules_meta.yml`.
- **Analysis** (`das/analysis/`): the five products above, assembled by `products.py`.
- **Report** (`das/report/`): renders `out/report.md`.

### Sigma subset supported by the evaluator

The evaluator reads `.yml` files and supports the subset exercised by the bundled
rules:

- dotted CloudTrail field paths;
- scalar equality and `*` / `?` wildcards;
- field lists as OR, and `|all` lists as AND;
- `|contains`, `|startswith`, `|endswith`, and Python-regex `|re`;
- map selections (AND), lists of maps (OR), and plain keyword lists;
- conditions using selection names, `and`, `or`, `not`, parentheses, `N of`,
  `all of`, and `them`.

It does not implement the full Sigma specification, processing pipelines,
backend conversion, or all modifiers and condition grammar. Malformed condition
expressions raise errors rather than being silently accepted. Use a full Sigma
engine for general-purpose rule evaluation.

## Vendor neutrality

A hard requirement. This reference implementation currently evaluates AWS CloudTrail only.
The collection-loop concepts may transfer to other cloud audit sources, but their field
mappings, rules, labels, and technique catalogues require separate validation. The bundled
rule corpus is vendor-neutral and uses the Sigma YAML subset documented above; it is not the
public SigmaHQ corpus and the evaluator does not claim full Sigma compatibility. `make
neutrality-check` fails the build if a commercial brand name leaks into the core path.

## AI step (optional, generic)

The behavioural-session summary uses a generic interface (`das/ai/summarize.py`) with a
**deterministic, offline default** — the project runs fully without any LLM. To plug one in,
implement `.summarize(facts) -> str` (`das/ai/llm_adapter.py` includes one example). The
adapter receives aggregated statistics only and cannot affect the five analytical products.
Output validation rejects unknown ATT&CK IDs, IPv4 addresses, and overlong text. The adapter
does not validate arbitrary indicator strings; treat any generated narrative as a draft for
human review.

## Optional extras (not required, offline-safe)

- `scripts/fetch_rules.sh` — pull the community SigmaHQ CloudTrail ruleset to run against real
  rules (written to the git-ignored `rules/sigmahq/`).
- `scripts/fetch_real_data.sh` — pointers to openly-licensed real CloudTrail datasets, plus
  `das/dataset/loaders.py` to run the pipeline over them.
- `pip install -e '.[llm]'` — install the optional Anthropic SDK for the Claude example
  adapter. To opt in, set `DAS_LLM=claude`; set credentials and `DAS_LLM_MODEL` for a model
  available to your account. Only aggregated statistics are sent to the provider.

## Independent validation

External data is not used by the default reproducible run. It can be validated only
through an explicit manifest that records the source, licence, collection period,
label method, and label scope:

```bash
make validate \
  DATA=data/external/<dataset> \
  MANIFEST=data/external/<manifest>.json \
  LABELS=data/external/<labels>.jsonl
```

The output is written to `out/validation.json`. Labelled data can produce TP/FP
precision, event-level recall, false-negative counts, Wilson 95% intervals, and
base-rate sensitivity. Unknown or missing labels remain `UNLABELLED`; see
`data/external/README.md` for provenance and label formats. Optional flags
`--rules-dir` and `--rules-meta` select a rule set and provenance mapping. The
validation report records dataset, label, rule, and provenance hashes.

The external-validation interface is implemented but has not been run on an
independently labelled public dataset, purple-team exercise, or production
telemetry for the results in this repository. Synthetic generator labels are
not independent ground truth.

The loader rejects malformed records, duplicate event IDs, and empty datasets
so invalid inputs cannot quietly produce success-shaped metrics. Treat real
CloudTrail and generated analysis outputs as sensitive: outcomes/reports can
contain account, principal, access-key, and source-IP identifiers. Do not commit
real telemetry or publish outputs without confirming data rights and sanitising
identifiers. The `data/external/` and `out/` paths are git-ignored by default.

## Rebuild the companion paper PDF

The paper source and figure appendix are in the parent directory. To regenerate
the PDF with the same source and captions:

```bash
.venv/bin/pip install -e '.[paper]'
make paper
```

The optional `paper` dependency group is separate from the offline analysis
runtime dependencies.

## License

Code: MIT (`LICENSE`). No third-party data or rules are bundled; see `THIRD_PARTY_NOTICES.md`.
