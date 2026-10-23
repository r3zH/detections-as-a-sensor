# Third-party notices

This project is MIT-licensed (see `LICENSE`). It ships **no third-party data or detection
rules**: the synthetic CloudTrail corpus (`data/corpus/`) and the example Sigma-format rules
(`rules/cloudtrail/`) are original works authored for this project.

## Runtime dependencies (installed via pip, not vendored)

| Component | License | Role |
|-----------|---------|------|
| PyYAML | MIT | Parse Sigma rules and config |
| pandas | BSD-3-Clause | Tabular analysis |
| networkx | BSD-3-Clause | Co-occurrence / attack-path graph |
| matplotlib (optional) | PSF/BSD-style | Notebook charts |
| pytest (optional) | MIT | Tests |

## Standards and optional external references (not bundled)

- **Sigma** — the open, community detection-rule format (SigmaHQ). We read standard Sigma
  YAML; `scripts/fetch_rules.sh` can *optionally* pull the community CloudTrail ruleset from
  SigmaHQ/sigma for users who want to run against it. Those rules carry their own license
  (Detection Rule License) and are never committed here.
- **MITRE ATT&CK** — technique IDs (e.g. T1530, T1562) used in `rules/cloudtrail/rules_meta.yml`
  and `das/analysis/technique_catalog.yml` reference the ATT&CK knowledge base
  (© The MITRE Corporation; ATT&CK is made available for use free of charge).
- **Stratus Red Team** and other open-source cloud attack-emulation tools are mentioned in the
  README only as optional ways to generate *real* telemetry in your own account. None is
  required, bundled, or endorsed.

## Vendor neutrality

AWS CloudTrail is used purely as a worked substrate; the method is cloud-provider-agnostic and
applies equally to Azure Activity logs and GCP Audit logs. No commercial product is required to
run this project, and the optional LLM step uses a generic interface with a deterministic,
offline default (no vendor API needed). See `make neutrality-check`.
