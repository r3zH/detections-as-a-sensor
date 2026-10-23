"""Load the rule -> (intel source, ATT&CK, deploy date) sidecar."""
from __future__ import annotations

from pathlib import Path

import yaml

from .. import config as C

_UNKNOWN = {
    "source": "Unmapped",
    "deployed": None,
    "attack": {"id": "unknown", "name": "Unmapped", "tactic": "Unknown"},
}


def load_rules_meta(path: str | Path = C.RULES_META_FILE) -> dict[str, dict]:
    p = Path(path)
    if not p.exists():
        return {}
    return yaml.safe_load(p.read_text()) or {}


def meta_for(meta: dict[str, dict], rule_id: str) -> dict:
    return meta.get(rule_id, _UNKNOWN)
