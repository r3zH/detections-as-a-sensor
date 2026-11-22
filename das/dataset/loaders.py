"""Optional, offline-safe loader for *real* CloudTrail you already have.

This is never required and fetches nothing. Point it at a file or directory of
CloudTrail exports (either {"Records":[...]} JSON, or one record per line JSONL,
optionally gzipped) to run the same pipeline over real telemetry. Real data has
no ground-truth labels, so outcomes are dispositioned as "unlabelled".
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path


def _read_text(p: Path) -> str:
    if p.suffix == ".gz":
        with gzip.open(p, "rt") as f:
            return f.read()
    return p.read_text()


def _records_from_text(text: str) -> list[dict]:
    text = text.strip()
    if not text:
        return []
    try:
        obj = json.loads(text)
        if isinstance(obj, dict) and "Records" in obj:
            records = obj["Records"]
            if not isinstance(records, list):
                raise ValueError("CloudTrail Records must be a JSON array")
        elif isinstance(obj, list):
            records = obj
        elif isinstance(obj, dict):
            records = [obj]
        else:
            raise ValueError("CloudTrail input must contain JSON objects")
    except json.JSONDecodeError:
        # JSON Lines
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise ValueError(f"CloudTrail record {index} must be a JSON object")
        for field in ("eventID", "eventTime", "eventSource", "eventName"):
            value = record.get(field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"CloudTrail record {index} lacks a valid {field}"
                )
    return records


def load_cloudtrail_path(path: str | Path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"No CloudTrail data at {p}")
    if p.is_dir():
        files = sorted(p.rglob("*"))
    elif p.is_file() and p.suffix in {".json", ".jsonl", ".gz"}:
        files = [p]
    else:
        raise ValueError(
            "CloudTrail input must be a directory or a .json, .jsonl, or .gz file"
        )
    records: list[dict] = []
    for f in files:
        if f.is_file() and f.suffix in {".json", ".jsonl", ".gz"}:
            records.extend(_records_from_text(_read_text(f)))
    if not records:
        raise ValueError(f"No CloudTrail records found at {p}")
    event_ids = [record["eventID"] for record in records]
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("CloudTrail input contains duplicate eventID values")
    return records


def load_external_labels(path: str | Path) -> dict[str, dict]:
    """Load external labels keyed by CloudTrail eventID.

    Accepted records are:
      {"event_id": "...", "label": "malicious|benign|unknown", ...}
    or the generator's
      {"eventID": "...", "label": "malicious|benign|unknown", ...}

    Unknown is preserved but is never converted into TP or FP.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"No external labels at {p}")
    records: dict[str, dict] = {}
    for line in _read_text(p).splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if not isinstance(rec, dict):
            raise ValueError("External label records must be JSON objects")
        event_id = rec.get("event_id") or rec.get("eventID")
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("External label record lacks event_id/eventID")
        if event_id in records:
            raise ValueError(f"Duplicate external label for event {event_id}")
        label = rec.get("label")
        if not isinstance(label, str) or label not in {
            "malicious", "benign", "unknown",
        }:
            raise ValueError(
                f"External label for {event_id} must be malicious, benign, or unknown")
        confidence = rec.get("label_confidence")
        if confidence is not None and (
            not isinstance(confidence, str)
            or confidence not in {"low", "medium", "high"}
        ):
            raise ValueError(
                f"Label confidence for {event_id} must be low, medium, or high")
        records[event_id] = {
            "event_id": event_id,
            "label": label,
            "campaign_id": rec.get("campaign_id"),
            "actor": rec.get("actor"),
            "label_source": rec.get("label_source"),
            "label_confidence": confidence,
        }
    return records
