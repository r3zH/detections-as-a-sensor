"""Product 3 - Intel source grading.

Grade each intel source by how well the detections it inspired hold up:
precision (TP / fires) across all its rules. Deployed-but-silent rules count
against nothing but are surfaced so you can see unvalidated coverage.
"""
from __future__ import annotations

from collections import defaultdict


def _grade(precision: float, fires: int) -> str:
    if fires == 0:
        return "N/A"
    if precision >= 0.90:
        return "A"
    if precision >= 0.75:
        return "B"
    if precision >= 0.50:
        return "C"
    if precision >= 0.25:
        return "D"
    return "F"


def build(outcomes: list[dict], meta: dict[str, dict]) -> dict:
    # rules deployed per source (includes silent rules)
    rules_by_source = defaultdict(set)
    for rid, m in meta.items():
        rules_by_source[m.get("source", "Unmapped")].add(rid)

    fires = defaultdict(int)
    tps = defaultdict(int)
    rule_fires = defaultdict(int)
    rule_tps = defaultdict(int)
    rule_source = {rid: m.get("source", "Unmapped") for rid, m in meta.items()}
    for o in outcomes:
        src = o["source_feed"]
        fires[src] += 1
        rule_fires[o["rule_id"]] += 1
        if o["disposition"] == "TP":
            tps[src] += 1
            rule_tps[o["rule_id"]] += 1

    sources = []
    for src, rule_ids in sorted(rules_by_source.items()):
        f, t = fires[src], tps[src]
        precision = round(t / f, 3) if f else 0.0
        silent = sorted(r for r in rule_ids if rule_fires[r] == 0)
        sources.append({
            "source": src,
            "rules_deployed": len(rule_ids),
            "rules_silent": silent,
            "fires": f,
            "true_positives": t,
            "false_positives": f - t,
            "precision": precision,
            "grade": _grade(precision, f),
        })
    sources.sort(key=lambda s: (-s["precision"], -s["fires"]))

    per_rule = []
    for rid in sorted(rule_source):
        f = rule_fires[rid]
        t = rule_tps[rid]
        per_rule.append({
            "rule_id": rid, "source": rule_source[rid],
            "fires": f, "true_positives": t, "false_positives": f - t,
            "precision": round(t / f, 3) if f else 0.0,
        })

    return {"by_source": sources, "by_rule": per_rule}
