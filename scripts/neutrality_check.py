#!/usr/bin/env python3
"""Fail if a commercial brand name leaks into the required core path.

The organizer requires vendor neutrality. The *core* runtime (data generation,
detection, analysis, rules) must name no commercial product. The optional LLM
adapter (das/ai/llm_adapter.py) is excluded: it documents one example provider
behind a generic interface and is never required to run.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = [
    "splunk", "datadog", "crowdstrike", "sentinelone", "elastic",
    "wiz", "palo alto", "paloalto", "chronicle", "sumo logic", "rapid7",
    "stratus", "microsoft defender", "qradar",
]
EXCLUDE = {ROOT / "das" / "ai" / "llm_adapter.py"}

TARGETS = [*(ROOT / "das").rglob("*.py"),
           *(ROOT / "rules" / "cloudtrail").glob("*.yml")]

pattern = re.compile("|".join(re.escape(w) for w in FORBIDDEN), re.IGNORECASE)


def main() -> int:
    hits = []
    for f in TARGETS:
        if f in EXCLUDE or "__pycache__" in f.parts:
            continue
        for i, line in enumerate(f.read_text().splitlines(), 1):
            if pattern.search(line):
                hits.append(f"{f.relative_to(ROOT)}:{i}: {line.strip()}")
    if hits:
        print("NEUTRALITY CHECK FAILED - commercial brand name in core path:")
        print("\n".join(hits))
        return 1
    print("Neutrality check passed: no commercial brand names in the core path.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
