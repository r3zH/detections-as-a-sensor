"""Product 5 - Drift / decay early-warning.

Two signals:
  * rule decay - a rule that fired true early in the window and then went silent
    (attacker evasion or a changed cloud API);
  * novelty - eventNames seen in malicious traffic that no rule matched at all.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _parse(ts: str) -> datetime:
    return datetime.strptime(ts, _FMT).replace(tzinfo=timezone.utc)


def build(outcomes: list[dict], corpus: list[dict], labels: dict[str, dict],
          decay_min_early: int = 3, recent_frac: float = 0.25,
          min_recent_window_events: int = 1) -> dict:
    if decay_min_early < 1:
        raise ValueError("decay_min_early must be at least 1")
    if not 0 < recent_frac < 1:
        raise ValueError("recent_frac must be between 0 and 1")
    if min_recent_window_events < 1:
        raise ValueError("min_recent_window_events must be at least 1")
    times = [_parse(o["event_time"]) for o in outcomes if o["event_time"]]
    if not times:
        return {"recent_cutoff": None, "decayed_rules": [], "novel_activity": []}
    lo, hi = min(times), max(times)
    cutoff = lo + (hi - lo) * (1 - recent_frac)
    recent_event_count = sum(
        1 for event in corpus
        if event.get("eventTime") and _parse(event["eventTime"]) >= cutoff
    )

    early = defaultdict(int)
    recent = defaultdict(int)
    for o in outcomes:
        if o["disposition"] != "TP":
            continue
        (recent if _parse(o["event_time"]) >= cutoff else early)[o["rule_id"]] += 1

    decayed = []
    for rid in sorted(set(early) | set(recent)):
        e, l = early[rid], recent[rid]
        if (recent_event_count >= min_recent_window_events
                and e >= decay_min_early and l == 0):
            decayed.append({
                "rule_id": rid,
                "early_tp": e,
                "late_tp": l,
                "note": "fired true earlier, silent in the recent window",
                "interpretation":
                    "possible traffic, rule, schema, provider, or attacker change",
                "confirmation_required": True,
            })

    # novelty: malicious events that produced no outcome at all
    detected_ids = {o["event_id"] for o in outcomes}
    novel = defaultdict(int)
    for e in corpus:
        eid = e.get("eventID", "")
        lab = labels.get(eid)
        if lab and lab.get("label") == "malicious" and eid not in detected_ids:
            novel[e.get("eventName", "")] += 1
    novel_activity = sorted(
        ({"event_name": k, "malicious_events": v} for k, v in novel.items()),
        key=lambda r: -r["malicious_events"])

    return {
        "recent_cutoff": cutoff.strftime(_FMT),
        "decayed_rules": decayed,
        "novel_activity": novel_activity,
        "calibration": {
            "decay_min_early_true_positives": decay_min_early,
            "recent_window_fraction": recent_frac,
            "minimum_recent_window_events": min_recent_window_events,
            "observed_recent_window_events": recent_event_count,
        },
        "scope":
            "change signal only; does not attribute cause to an adversary or provider",
    }
