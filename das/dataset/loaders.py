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
            return list(obj["Records"])
        if isinstance(obj, list):
            return obj
        return [obj]
    except json.JSONDecodeError:
        # JSON Lines
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def load_cloudtrail_path(path: str | Path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"No CloudTrail data at {p}")
    files = sorted(p.rglob("*")) if p.is_dir() else [p]
    records: list[dict] = []
    for f in files:
        if f.is_file() and f.suffix in {".json", ".jsonl", ".gz"}:
            records.extend(_records_from_text(_read_text(f)))
    return records
