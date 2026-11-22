"""Reproducibility metadata for datasets, rules, and validation runs."""
from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path

from . import config as C


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _display_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(C.ROOT.resolve()).as_posix()
    except ValueError:
        return resolved.name


def file_manifest(path: str | Path) -> dict:
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Cannot create provenance for missing path: {target}")
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.is_file()
    )
    entries = [
        {
            "path": str(file.relative_to(target)) if target.is_dir() else file.name,
            "size_bytes": file.stat().st_size,
            "sha256": _sha256_file(file),
        }
        for file in files
    ]
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()
    return {
        "path": _display_path(target),
        "files": entries,
        "sha256": hashlib.sha256(canonical).hexdigest(),
    }


def run_manifest(
    corpus_path: str | Path,
    labels_path: str | Path | None,
    rules_dir: str | Path,
    rules_meta_path: str | Path,
    settings: dict | None = None,
) -> dict:
    return {
        "implementation_version": "0.1.0",
        "evaluator": "das-sigma-subset-v1",
        "python_version": platform.python_version(),
        "generator_seed":
            C.SEED if Path(corpus_path).resolve() == C.CORPUS_FILE.resolve() else None,
        "configuration": settings or {},
        "inputs": {
            "corpus": file_manifest(corpus_path),
            "labels": file_manifest(labels_path) if labels_path else None,
            "rules": file_manifest(rules_dir),
            "rule_provenance": file_manifest(rules_meta_path),
        },
    }
