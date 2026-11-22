"""Small-sample and de-duplication helpers for intelligence products."""
from __future__ import annotations

import math


def wilson_interval(successes: int, total: int, z: float = 1.96) -> dict:
    if (isinstance(successes, bool) or not isinstance(successes, int)
            or isinstance(total, bool) or not isinstance(total, int)
            or successes < 0 or total < 0 or successes > total):
        raise ValueError("successes and total must be integer counts with 0 <= successes <= total")
    if not math.isfinite(z) or z <= 0:
        raise ValueError("z must be a finite positive number")
    if total == 0:
        return {"lower": None, "upper": None}
    point = successes / total
    denominator = 1 + z * z / total
    centre = (point + z * z / (2 * total)) / denominator
    radius = z * math.sqrt(
        point * (1 - point) / total + z * z / (4 * total * total)
    ) / denominator
    return {
        "lower": round(max(0.0, centre - radius), 4),
        "upper": round(min(1.0, centre + radius), 4),
    }


def small_sample_warning(total: int) -> str | None:
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        raise ValueError("total must be a non-negative integer")
    if total == 0:
        return "No known-labelled events; precision is not estimable."
    if total < 30:
        return "Small sample: conclusions should be treated as directional."
    if total < 100:
        return "Moderate sample: confidence intervals are materially wide."
    return None


def dedupe_events(outcomes: list[dict], disposition: str | None = None) -> list[dict]:
    """Deduplicate rule matches at the event level while preserving outcome evidence."""
    event_to_outcomes: dict[str, list[dict]] = {}
    for outcome in outcomes:
        event_to_outcomes.setdefault(outcome["event_id"], []).append(outcome)

    result = []
    for event_id, matches in event_to_outcomes.items():
        selected = matches
        if disposition is not None:
            selected = [match for match in matches if match["disposition"] == disposition]
        if not selected:
            continue
        representative = dict(selected[0])
        representative["_rule_matches"] = len(matches)
        representative["_matching_rules"] = sorted({match["rule_id"] for match in matches})
        representative["_matching_dispositions"] = sorted(
            {match["disposition"] for match in matches}
        )
        result.append(representative)
    return result
