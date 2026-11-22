"""Run rules over the corpus and emit dispositioned detection outcomes.

An *outcome* is the atom of the whole method: one (rule, event) match, enriched
with the rule's intel source + ATT&CK mapping and a TP/FP/unlabelled disposition.
One event can produce several outcomes (it may trip several rules), which is what
makes co-occurrence analysis possible.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from .. import config as C
from .evaluator import SigmaRule, load_rules, rule_matches
from .rules_meta import load_rules_meta, meta_for


@dataclass
class Outcome:
    event_id: str
    event_time: str
    account_id: str
    principal: str
    principal_type: str
    access_key_id: str
    source_ip: str
    event_name: str
    event_source: str
    region: str
    rule_id: str
    rule_title: str
    attack_id: str
    attack_name: str
    tactic: str
    source_feed: str
    disposition: str          # TP | FP | UNLABELLED
    campaign_id: str | None
    session_key: str


def _session_key(event: dict, label: dict | None) -> str:
    """Best-effort observable session key.

    Campaign labels remain evaluation-only metadata. They must never become
    the grouping key used by campaign/clustering analysis.
    """
    ident = event.get("userIdentity", {}) or {}
    day = event.get("eventTime", "")[:10]
    actor = ident.get("accessKeyId") or ident.get("principalId") or ident.get("userName") or "?"
    return (
        f"{event.get('recipientAccountId', '?')}:"
        f"{actor}:{event.get('sourceIPAddress', '?')}:{day}"
    )


def _disposition(label: dict | None) -> str:
    if label is None:
        return "UNLABELLED"
    disposition = label.get("label")
    if disposition == "malicious":
        return "TP"
    if disposition == "benign":
        return "FP"
    return "UNLABELLED"


def run_detection(corpus: list[dict], labels: dict[str, dict] | None,
                  rules: list[SigmaRule] | None = None,
                  meta: dict[str, dict] | None = None) -> list[Outcome]:
    rules = rules if rules is not None else load_rules(C.RULES_DIR)
    meta = meta if meta is not None else load_rules_meta()
    labels = labels or {}
    outcomes: list[Outcome] = []
    for event in corpus:
        eid = event.get("eventID", "")
        label = labels.get(eid)
        ident = event.get("userIdentity", {}) or {}
        for rule in rules:
            if not rule_matches(rule, event):
                continue
            m = meta_for(meta, rule.rule_id)
            atk = m.get("attack", {})
            outcomes.append(Outcome(
                event_id=eid,
                event_time=event.get("eventTime", ""),
                account_id=event.get("recipientAccountId", ""),
                principal=ident.get("userName", ident.get("arn", "?")),
                principal_type=ident.get("type", "?"),
                access_key_id=ident.get("accessKeyId", ""),
                source_ip=event.get("sourceIPAddress", ""),
                event_name=event.get("eventName", ""),
                event_source=event.get("eventSource", ""),
                region=event.get("awsRegion", ""),
                rule_id=rule.rule_id,
                rule_title=rule.title,
                attack_id=atk.get("id", "unknown"),
                attack_name=atk.get("name", "Unmapped"),
                tactic=atk.get("tactic", "Unknown"),
                source_feed=m.get("source", "Unmapped"),
                disposition=_disposition(label),
                campaign_id=(label or {}).get("campaign_id"),
                session_key=_session_key(event, label),
            ))
    return outcomes


def write_outcomes(outcomes: list[Outcome]) -> None:
    C.OUT_DIR.mkdir(parents=True, exist_ok=True)
    with C.OUTCOMES_FILE.open("w") as f:
        for o in outcomes:
            f.write(json.dumps(asdict(o), separators=(",", ":")) + "\n")


def load_outcomes() -> list[dict]:
    with C.OUTCOMES_FILE.open() as f:
        return [json.loads(line) for line in f if line.strip()]
