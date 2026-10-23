"""Product 4 - Collection gaps -> Priority Intelligence Requirements (PIRs).

Walk a provider-agnostic technique catalogue. Techniques that are seen in
malicious traffic but never truly detected, or that have no rule at all, become
prioritised collection requirements.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path

import yaml

from .. import config as C

_RANK = {"HIGH": 0, "MED": 1, "LOW": 2}


def load_catalog(path: str | Path = C.TECHNIQUE_CATALOG_FILE) -> list[dict]:
    return yaml.safe_load(Path(path).read_text()) or []


def build(outcomes: list[dict], corpus: list[dict], labels: dict[str, dict],
          meta: dict[str, dict], catalog: list[dict] | None = None) -> dict:
    catalog = catalog if catalog is not None else load_catalog()
    covered_ids = {m.get("attack", {}).get("id") for m in meta.values()}

    tp_by_tech = defaultdict(int)
    fires_by_tech = defaultdict(int)
    for o in outcomes:
        fires_by_tech[o["attack_id"]] += 1
        if o["disposition"] == "TP":
            tp_by_tech[o["attack_id"]] += 1

    # malicious eventName frequencies (ground truth)
    mal_evt = defaultdict(int)
    for e in corpus:
        lab = labels.get(e.get("eventID", ""))
        if lab and lab.get("label") == "malicious":
            mal_evt[e.get("eventName", "")] += 1

    pirs = []
    for tech in catalog:
        tid = tech["id"]
        indicators = tech.get("indicators", [])
        mal_evidence = sum(mal_evt.get(ind, 0) for ind in indicators)
        tp = tp_by_tech.get(tid, 0)
        fires = fires_by_tech.get(tid, 0)
        covered = tid in covered_ids

        if not covered:
            priority = "HIGH" if mal_evidence > 0 else "LOW"
            reason = ("No rule maps to this technique; "
                      + (f"seen in {mal_evidence} malicious events (undetected)."
                         if mal_evidence else "no activity observed yet."))
        elif tp == 0 and mal_evidence > 0:
            priority = "HIGH"
            reason = (f"Rule(s) exist but never fired true while the technique "
                      f"appears in {mal_evidence} malicious events (missed).")
        elif fires == 0:
            priority = "MED"
            reason = "Rule deployed but never fired - coverage is unvalidated."
        else:
            continue  # adequately covered and validated

        pirs.append({
            "technique_id": tid, "technique": tech["name"], "tactic": tech["tactic"],
            "priority": priority, "malicious_evidence": mal_evidence,
            "true_positives": tp, "fires": fires, "reason": reason,
        })

    pirs.sort(key=lambda p: (_RANK[p["priority"]], -p["malicious_evidence"]))
    return {"pirs": pirs, "n_catalog": len(catalog)}
