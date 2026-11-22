"""Product 3 - Intel source grading.

Grade each intel source by how well the detections it inspired hold up:
precision (TP / known-labelled outcomes) across all its rules. Unlabelled
outcomes are reported separately and never treated as false positives.
Deployed-but-silent rules count against nothing but are surfaced so you can
see unvalidated coverage.
"""
from __future__ import annotations

from collections import defaultdict

from .statistics import small_sample_warning, wilson_interval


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
    fps = defaultdict(int)
    unlabelled = defaultdict(int)
    rule_fires = defaultdict(int)
    rule_tps = defaultdict(int)
    rule_fps = defaultdict(int)
    rule_unlabelled = defaultdict(int)
    rule_source = {rid: m.get("source", "Unmapped") for rid, m in meta.items()}
    source_tp_events = defaultdict(set)
    source_fp_events = defaultdict(set)
    source_known_events = defaultdict(set)
    for o in outcomes:
        src = o["source_feed"]
        rule_id = o["rule_id"]
        rule_source.setdefault(rule_id, src)
        rules_by_source[src].add(rule_id)
        fires[src] += 1
        rule_fires[rule_id] += 1
        if o["disposition"] == "TP":
            tps[src] += 1
            rule_tps[rule_id] += 1
            source_tp_events[src].add(o["event_id"])
            source_known_events[src].add(o["event_id"])
        elif o["disposition"] == "FP":
            fps[src] += 1
            rule_fps[rule_id] += 1
            source_fp_events[src].add(o["event_id"])
            source_known_events[src].add(o["event_id"])
        elif o["disposition"] == "UNLABELLED":
            unlabelled[src] += 1
            rule_unlabelled[rule_id] += 1
        else:
            raise ValueError(f"Unknown outcome disposition: {o['disposition']!r}")

    sources = []
    for src, rule_ids in sorted(rules_by_source.items()):
        f, t = fires[src], tps[src]
        fp = fps[src]
        known = t + fp
        precision = round(t / known, 3) if known else None
        unique_known = len(source_known_events[src])
        unique_tp = len(source_tp_events[src])
        unique_precision = (
            round(unique_tp / unique_known, 3) if unique_known else None
        )
        silent = sorted(r for r in rule_ids if rule_fires[r] == 0)
        sources.append({
            "source": src,
            "rules_deployed": len(rule_ids),
            "rules_silent": silent,
            "fires": f,
            "true_positives": t,
            "false_positives": fp,
            "unlabelled": unlabelled[src],
            "precision": precision,
            "precision_95ci":
                wilson_interval(t, known) if known else
                {"lower": None, "upper": None},
            "unique_known_events": unique_known,
            "unique_tp_events": unique_tp,
            "unique_fp_events": len(source_fp_events[src]),
            "unique_event_precision": unique_precision,
            "unique_event_precision_95ci":
                wilson_interval(unique_tp, unique_known) if unique_known else
                {"lower": None, "upper": None},
            "warning": small_sample_warning(known),
            "scope": "environment-specific rule precision for this source and period",
            "grade": _grade(precision, known) if precision is not None else "N/A",
        })
    sources.sort(key=lambda s: (
        -(s["precision"] if s["precision"] is not None else -1),
        -s["fires"],
    ))

    per_rule = []
    for rid in sorted(rule_source):
        f = rule_fires[rid]
        t = rule_tps[rid]
        fp = rule_fps[rid]
        known = t + fp
        per_rule.append({
            "rule_id": rid, "source": rule_source[rid],
            "fires": f, "true_positives": t, "false_positives": fp,
            "unlabelled": rule_unlabelled[rid],
            "precision": round(t / known, 3) if known else None,
            "precision_95ci":
                wilson_interval(t, known) if known else
                {"lower": None, "upper": None},
            "warning": small_sample_warning(known),
        })

    return {"by_source": sources, "by_rule": per_rule}
