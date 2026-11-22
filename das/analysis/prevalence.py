"""Product 1 - Local ATT&CK-Cloud prevalence.

What techniques actually fire against *your* tenants, from true-positive
outcomes, and how much of that is identity-centric activity.
"""
from __future__ import annotations

from collections import defaultdict

from .statistics import small_sample_warning, wilson_interval

IDENTITY_TACTICS = {
    "Discovery", "Credential Access", "Persistence",
    "Privilege Escalation", "Initial Access",
}


def _unique_key_counts(outcomes):
    c = defaultdict(set)
    for o in outcomes:
        c[(o["attack_id"], o["attack_name"], o["tactic"])].add(o["event_id"])
    return {key: len(event_ids) for key, event_ids in c.items()}


def build(outcomes: list[dict]) -> dict:
    tp = [o for o in outcomes if o["disposition"] == "TP"]
    fp = [o for o in outcomes if o["disposition"] == "FP"]
    unlabelled = [o for o in outcomes if o["disposition"] == "UNLABELLED"]
    unique_tp_ids = {o["event_id"] for o in tp}
    unique_fp_ids = {o["event_id"] for o in fp}
    conflicting_ids = unique_tp_ids & unique_fp_ids
    if conflicting_ids:
        raise ValueError(
            "Events cannot have both TP and FP outcomes: "
            + ", ".join(sorted(conflicting_ids))
        )

    outcome_known = len(tp) + len(fp)
    unique_known_ids = unique_tp_ids | unique_fp_ids
    event_known = len(unique_known_ids)

    tech_tp = _unique_key_counts(tp)
    tech_fp = _unique_key_counts(fp)
    keys = set(tech_tp) | set(tech_fp)
    by_technique = sorted(
        ({"id": k[0], "name": k[1], "tactic": k[2],
          "tp": tech_tp.get(k, 0), "fp": tech_fp.get(k, 0),
          "total": tech_tp.get(k, 0) + tech_fp.get(k, 0)} for k in keys),
        key=lambda r: (-r["tp"], -r["total"], r["id"]),
    )

    by_tactic = defaultdict(int)
    for o in tp:
        by_tactic[o["tactic"]] += 1

    by_account = defaultdict(int)
    for o in tp:
        by_account[o["account_id"]] += 1

    unique_identity_ids = {
        o["event_id"] for o in tp if o["tactic"] in IDENTITY_TACTICS
    }
    unique_identity_share = (
        round(len(unique_identity_ids) / len(unique_tp_ids), 3)
        if unique_tp_ids else 0.0
    )

    identity_tp = sum(n for t, n in by_tactic.items() if t in IDENTITY_TACTICS)
    identity_share = round(identity_tp / len(tp), 3) if tp else 0.0
    outcome_precision = len(tp) / outcome_known if outcome_known else None
    event_precision = len(unique_tp_ids) / event_known if event_known else None

    return {
        "totals": {
            "tp": len(tp),
            "fp": len(fp),
            "unlabelled_outcomes": len(unlabelled),
            "unlabelled_events": len({o["event_id"] for o in unlabelled}),
            "precision": round(outcome_precision, 3) if outcome_precision is not None else None,
            "known_outcomes": outcome_known,
            "unique_tp_events": len(unique_tp_ids),
            "unique_fp_events": len(unique_fp_ids),
            "unique_known_events": event_known,
            "unique_event_precision":
                round(event_precision, 3) if event_precision is not None else None,
            "outcome_precision_95ci":
                wilson_interval(len(tp), outcome_known) if outcome_known else
                {"lower": None, "upper": None},
            "unique_event_precision_95ci":
                wilson_interval(len(unique_tp_ids), event_known) if event_known else
                {"lower": None, "upper": None},
            "warning": small_sample_warning(outcome_known),
        },
        "by_technique": by_technique,
        "by_tactic": sorted(({"tactic": t, "tp": n} for t, n in by_tactic.items()),
                            key=lambda r: -r["tp"]),
        "by_account": sorted(({"account_id": a, "tp": n} for a, n in by_account.items()),
                             key=lambda r: -r["tp"]),
        "identity_share": identity_share,
        "unique_event_identity_share": unique_identity_share,
    }
