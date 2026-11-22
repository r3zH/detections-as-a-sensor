"""Simple baselines for distinguishing the loop from raw firing volume."""
from __future__ import annotations

from collections import Counter


def build(outcomes: list[dict]) -> dict:
    fires = Counter(outcome["rule_id"] for outcome in outcomes)
    tp = Counter(
        outcome["rule_id"]
        for outcome in outcomes
        if outcome["disposition"] == "TP"
    )
    fp = Counter(
        outcome["rule_id"]
        for outcome in outcomes
        if outcome["disposition"] == "FP"
    )
    unlabelled = Counter(
        outcome["rule_id"]
        for outcome in outcomes
        if outcome["disposition"] == "UNLABELLED"
    )

    raw_volume = sorted(
        (
            {
                "rule_id": rule_id,
                "fires": fire_count,
                "tp": tp[rule_id],
                "fp": fp[rule_id],
                "unlabelled": unlabelled[rule_id],
            }
            for rule_id, fire_count in fires.items()
        ),
        key=lambda row: (-row["fires"], row["rule_id"]),
    )

    unique_raw_events = Counter(
        outcome["event_id"] for outcome in outcomes
    )
    unique_tp_events = Counter(
        outcome["event_id"]
        for outcome in outcomes
        if outcome["disposition"] == "TP"
    )

    return {
        "name": "raw-rule-volume",
        "description":
            "Ranks rules solely by outcome count; it does not grade provenance "
            "or apply disposition-aware product logic.",
        "raw_volume": raw_volume,
        "raw_unique_events": len(unique_raw_events),
        "raw_unique_tp_events": len(unique_tp_events),
    }
