"""Generate the deterministic, labeled CloudTrail corpus.

Output:
  data/corpus/corpus.jsonl   one CloudTrail record per line (pure telemetry)
  data/corpus/labels.jsonl   one {event_id, label, campaign_id, actor} per line
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone

from .. import config as C
from . import scenarios as S

# Fixed reference "now" so eventTime values are stable across runs.
REF_NOW = datetime(2026, 2, 1, tzinfo=timezone.utc)


def build_corpus(seed: int = C.SEED) -> tuple[list[dict], list[dict]]:
    rng = random.Random(seed)
    window_start = REF_NOW - timedelta(days=C.WINDOW_DAYS)
    accounts = [S.account_id(i) for i in range(C.N_ACCOUNTS)]
    pairs: list[tuple[dict, dict]] = []

    # Benign automation + humans, spread across every day and account.
    for day in range(C.WINDOW_DAYS):
        day_start = window_start + timedelta(days=day)
        for _ in range(C.BENIGN_SESSIONS_PER_DAY):
            acct = rng.choice(accounts)
            start = day_start + timedelta(seconds=rng.randint(0, 86399))
            pairs.extend(S.benign_session(rng, start, acct))

    # Automated harvester campaigns, scattered through the window. After
    # DRIFT_DAY the resource-abuse technique changes (rule decay).
    for i in range(C.N_HARVESTER_CAMPAIGNS):
        day = rng.randint(0, C.WINDOW_DAYS - 1)
        start = window_start + timedelta(days=day, seconds=rng.randint(0, 86399))
        post_drift = day >= C.DRIFT_DAY
        pairs.extend(S.harvester_campaign(
            rng, start, rng.choice(accounts), f"harvester-{i:03d}", post_drift))

    # Sort chronologically, like a real CloudTrail export.
    pairs.sort(key=lambda p: p[0]["eventTime"])
    events = [e for e, _ in pairs]
    labels = [l for _, l in pairs]
    return events, labels


def write_corpus(seed: int = C.SEED) -> tuple[int, int]:
    events, labels = build_corpus(seed)
    C.DATA_DIR.mkdir(parents=True, exist_ok=True)
    with C.CORPUS_FILE.open("w") as f:
        for e in events:
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
    with C.LABELS_FILE.open("w") as f:
        for l in labels:
            f.write(json.dumps(l, separators=(",", ":")) + "\n")
    n_mal = sum(1 for l in labels if l["label"] == "malicious")
    return len(events), n_mal


def load_corpus() -> list[dict]:
    with C.CORPUS_FILE.open() as f:
        return [json.loads(line) for line in f if line.strip()]


def load_labels() -> dict[str, dict]:
    out: dict[str, dict] = {}
    with C.LABELS_FILE.open() as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                out[rec["event_id"]] = rec
    return out
