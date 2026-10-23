"""Product 1 - Local ATT&CK-Cloud prevalence.

What techniques actually fire against *your* tenants, from true-positive
outcomes, and how much of that is identity-centric activity.
"""
from __future__ import annotations

from collections import defaultdict

IDENTITY_TACTICS = {
    "Discovery", "Credential Access", "Persistence",
    "Privilege Escalation", "Initial Access",
}


def _key_counts(outcomes, keyfn, disp):
    c = defaultdict(int)
    for o in outcomes:
        if o["disposition"] == disp:
            c[keyfn(o)] += 1
    return c


def build(outcomes: list[dict]) -> dict:
    tp = [o for o in outcomes if o["disposition"] == "TP"]
    fp = [o for o in outcomes if o["disposition"] == "FP"]

    tech_tp = _key_counts(outcomes, lambda o: (o["attack_id"], o["attack_name"], o["tactic"]), "TP")
    tech_fp = _key_counts(outcomes, lambda o: (o["attack_id"], o["attack_name"], o["tactic"]), "FP")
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

    identity_tp = sum(n for t, n in by_tactic.items() if t in IDENTITY_TACTICS)
    identity_share = round(identity_tp / len(tp), 3) if tp else 0.0

    return {
        "totals": {"tp": len(tp), "fp": len(fp),
                   "precision": round(len(tp) / (len(tp) + len(fp)), 3) if (tp or fp) else 0.0},
        "by_technique": by_technique,
        "by_tactic": sorted(({"tactic": t, "tp": n} for t, n in by_tactic.items()),
                            key=lambda r: -r["tp"]),
        "by_account": sorted(({"account_id": a, "tp": n} for a, n in by_account.items()),
                             key=lambda r: -r["tp"]),
        "identity_share": identity_share,
    }
