"""Turn a campaign cluster into a short, human-readable intelligence note.

Default path is deterministic and offline. If an adapter is supplied, its output
must pass validation (no invented ATT&CK IDs, bounded length) or we fall back.
"""
from __future__ import annotations

import re

_TID = re.compile(r"T\d{4}(?:\.\d{3})?")


def build_facts(cooccurrence: dict, prevalence: dict) -> dict:
    top = prevalence.get("by_technique", [])[:5]
    return {
        "n_sessions": cooccurrence.get("n_sessions", 0),
        "n_harvester_sessions": cooccurrence.get("n_harvester_sessions", 0),
        "harvester_share": cooccurrence.get("harvester_share", 0.0),
        "chain": cooccurrence.get("representative_chain", []),
        "identity_share": prevalence.get("identity_share", 0.0),
        "top_techniques": [{"id": t["id"], "name": t["name"], "tp": t["tp"]} for t in top],
        "allowed_ids": sorted({t["id"] for t in top}),
    }


def deterministic_summary(facts: dict) -> str:
    chain = " -> ".join(facts["chain"]) if facts["chain"] else "no clear chain"
    tops = ", ".join(f"{t['name']} ({t['id']}, {t['tp']} TP)"
                     for t in facts["top_techniques"]) or "none"
    pct_id = round(facts["identity_share"] * 100)
    pct_h = round(facts["harvester_share"] * 100)
    return (
        f"The detection pipeline reconstructed {facts['n_harvester_sessions']} of "
        f"{facts['n_sessions']} true-positive sessions as a recurring automated pattern "
        f"({pct_h}% of sessions) that moves {chain}. Identity-centric activity accounts "
        f"for {pct_id}% of true detections. Most prevalent techniques: {tops}. "
        f"This is consistent with an opportunistic credential-harvesting campaign driven "
        f"by stolen keys rather than a targeted intrusion."
    )


def validate_summary(text: str, facts: dict) -> bool:
    """Reject output that invents ATT&CK IDs or runs too long."""
    if not text or len(text) > 1200:
        return False
    allowed = set(facts.get("allowed_ids", []))
    for tid in _TID.findall(text):
        if tid not in allowed:
            return False
    return True


def summarize(cooccurrence: dict, prevalence: dict, adapter=None) -> dict:
    facts = build_facts(cooccurrence, prevalence)
    if adapter is not None:
        try:
            text = adapter.summarize(facts)
        except Exception as e:  # never let the optional path break the pipeline
            return {"summary": deterministic_summary(facts),
                    "generator": "deterministic",
                    "note": f"adapter error, used fallback: {e}", "facts": facts}
        if text and validate_summary(text, facts):
            return {"summary": text.strip(),
                    "generator": f"llm:{getattr(adapter, 'name', 'unknown')}",
                    "facts": facts}
        return {"summary": deterministic_summary(facts),
                "generator": "deterministic",
                "note": "adapter output failed validation, used fallback", "facts": facts}
    return {"summary": deterministic_summary(facts),
            "generator": "deterministic", "facts": facts}
