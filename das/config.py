"""Central paths and knobs.

The fixed seed makes generated events and analytical values reproducible. Run
metadata includes timestamps and environment versions, so report files are not
byte-for-byte identical between runs.
"""
from __future__ import annotations

from pathlib import Path

# --- paths -----------------------------------------------------------------
ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data" / "corpus"
RULES_DIR = ROOT / "rules" / "cloudtrail"
OUT_DIR = ROOT / "out"
PRODUCTS_DIR = OUT_DIR / "products"

CORPUS_FILE = DATA_DIR / "corpus.jsonl"          # pure CloudTrail records
LABELS_FILE = DATA_DIR / "labels.jsonl"          # event_id -> ground-truth label
OUTCOMES_FILE = OUT_DIR / "outcomes.jsonl"       # detection outcomes
REPORT_FILE = OUT_DIR / "report.md"

RULES_META_FILE = RULES_DIR / "rules_meta.yml"
TECHNIQUE_CATALOG_FILE = ROOT / "das" / "analysis" / "technique_catalog.yml"

# --- generator knobs -------------------------------------------------------
SEED = 1337
# Observation window the "SOC" has been collecting over.
WINDOW_DAYS = 28
N_ACCOUNTS = 4                    # multi-account tenant
N_HARVESTER_CAMPAIGNS = 30       # automated, relentless -> repeated outcomes
BENIGN_SESSIONS_PER_DAY = 18     # CI/CD, Terraform, autoscaling, human admins

# After this day the attacker changes one technique, so a rule quietly decays
# (demonstrates drift / rule-decay early warning).
DRIFT_DAY = 21

ANON_ACCOUNT_BASE = 1000000000  # recipientAccountId values 100000000x (test-only)
