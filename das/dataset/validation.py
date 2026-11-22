"""Protocol for independent, externally labelled validation runs."""
from __future__ import annotations

import json
from pathlib import Path

from .loaders import load_cloudtrail_path, load_external_labels
from ..detect.outcomes import run_detection
from ..detect.evaluator import load_rules
from ..detect.rules_meta import load_rules_meta
from ..analysis.statistics import small_sample_warning, wilson_interval
from .. import config as C
from ..provenance import file_manifest, run_manifest


REQUIRED_MANIFEST_FIELDS = {
    "name",
    "source",
    "license",
    "collection_period",
    "label_method",
    "label_scope",
}


def load_manifest(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"No validation manifest at {p}")
    manifest = json.loads(p.read_text())
    if not isinstance(manifest, dict):
        raise ValueError("Validation manifest must be a JSON object")
    missing = sorted(REQUIRED_MANIFEST_FIELDS - set(manifest))
    if missing:
        raise ValueError(
            "Validation manifest missing required fields: " + ", ".join(missing))
    invalid = sorted(
        field for field in REQUIRED_MANIFEST_FIELDS
        if not isinstance(manifest[field], str) or not manifest[field].strip()
    )
    if invalid:
        raise ValueError(
            "Validation manifest fields must be non-empty strings: "
            + ", ".join(invalid)
        )
    return manifest


def _base_rate_sensitivity(
    detected_malicious: int,
    missed_malicious: int,
    detected_benign: int,
    undetected_benign: int,
) -> dict:
    malicious_total = detected_malicious + missed_malicious
    benign_total = detected_benign + undetected_benign
    if not malicious_total or not benign_total:
        return {
            "available": False,
            "reason": "Both malicious and benign ground-truth events are required.",
            "scenarios": [],
        }

    sensitivity = detected_malicious / malicious_total
    specificity = undetected_benign / benign_total
    scenarios = []
    for prevalence in (0.01, 0.05, 0.10, 0.25, 0.50):
        denominator = (
            sensitivity * prevalence
            + (1 - specificity) * (1 - prevalence)
        )
        ppv = sensitivity * prevalence / denominator if denominator else None
        scenarios.append({
            "assumed_malicious_prevalence": prevalence,
            "expected_precision": round(ppv, 4) if ppv is not None else None,
        })
    return {
        "available": True,
        "observed_sensitivity": round(sensitivity, 4),
        "observed_specificity": round(specificity, 4),
        "scenarios": scenarios,
        "warning":
            "Illustrative Bayes recalculation only; assumes sensitivity and "
            "specificity transfer unchanged to each hypothetical base rate.",
    }


def validate_dataset(
    corpus_path: str | Path,
    manifest_path: str | Path,
    labels_path: str | Path | None = None,
    rules_dir: str | Path = C.RULES_DIR,
    rules_meta_path: str | Path = C.RULES_META_FILE,
) -> dict:
    """Run rules over an external dataset and report only supportable evidence."""
    manifest = load_manifest(manifest_path)
    corpus = load_cloudtrail_path(corpus_path)
    labels = load_external_labels(labels_path) if labels_path else None
    rules = load_rules(rules_dir, metadata_path=rules_meta_path)
    rule_meta = load_rules_meta(rules_meta_path)
    outcomes = run_detection(corpus, labels, rules=rules, meta=rule_meta)
    event_times = sorted(
        event["eventTime"] for event in corpus if event.get("eventTime")
    )

    disposition = {"TP": 0, "FP": 0, "UNLABELLED": 0}
    for outcome in outcomes:
        disposition[outcome.disposition] += 1

    corpus_ids = {event.get("eventID", "") for event in corpus}
    matched_event_ids = {outcome.event_id for outcome in outcomes}
    known_dispositions = disposition["TP"] + disposition["FP"]
    labels_in_corpus = (
        {event_id: label for event_id, label in labels.items() if event_id in corpus_ids}
        if labels is not None else {}
    )
    labels_outside_corpus = (
        sorted(set(labels) - corpus_ids) if labels is not None else []
    )
    unknown_label_ids = {
        event_id for event_id, label in labels_in_corpus.items()
        if label.get("label") == "unknown"
    }
    malicious_ids = (
        {
            event_id
            for event_id, label in labels_in_corpus.items()
            if label.get("label") == "malicious"
        }
        if labels is not None else set()
    )
    benign_ids = {
        event_id for event_id, label in labels_in_corpus.items()
        if label.get("label") == "benign"
    }
    known_label_ids = malicious_ids | benign_ids
    detected_malicious_ids = matched_event_ids & malicious_ids
    false_negative_ids = malicious_ids - detected_malicious_ids
    detected_benign_ids = matched_event_ids & benign_ids
    true_negative_ids = benign_ids - detected_benign_ids
    recall = (
        len(detected_malicious_ids) / len(malicious_ids)
        if malicious_ids else None
    )
    event_precision_denominator = len(detected_malicious_ids) + len(detected_benign_ids)
    event_precision = (
        len(detected_malicious_ids) / event_precision_denominator
        if event_precision_denominator else None
    )

    detected_unlabelled_ids = matched_event_ids - known_label_ids
    event_precision_unknown_bounds = {
        "lower": (
            round(
                len(detected_malicious_ids)
                / (event_precision_denominator + len(detected_unlabelled_ids)),
                4,
            )
            if event_precision_denominator + len(detected_unlabelled_ids) else None
        ),
        "upper": (
            round(
                (len(detected_malicious_ids) + len(detected_unlabelled_ids))
                / (event_precision_denominator + len(detected_unlabelled_ids)),
                4,
            )
            if event_precision_denominator + len(detected_unlabelled_ids) else None
        ),
    }
    unknown_outcome_count = disposition["UNLABELLED"]
    outcome_precision_unknown_bounds = {
        "lower": (
            round(disposition["TP"] / (known_dispositions + unknown_outcome_count), 4)
            if known_dispositions + unknown_outcome_count else None
        ),
        "upper": (
            round(
                (disposition["TP"] + unknown_outcome_count)
                / (known_dispositions + unknown_outcome_count),
                4,
            )
            if known_dispositions + unknown_outcome_count else None
        ),
    }
    source_stats: dict[str, dict] = {}
    source_event_ids: dict[str, set[str]] = {}
    source_tp_event_ids: dict[str, set[str]] = {}
    source_fp_event_ids: dict[str, set[str]] = {}
    for outcome in outcomes:
        stats = source_stats.setdefault(
            outcome.source_feed,
            {"fires": 0, "tp": 0, "fp": 0, "unlabelled": 0},
        )
        stats["fires"] += 1
        source_event_ids.setdefault(outcome.source_feed, set()).add(outcome.event_id)
        if outcome.disposition == "TP":
            stats["tp"] += 1
            source_tp_event_ids.setdefault(outcome.source_feed, set()).add(outcome.event_id)
        elif outcome.disposition == "FP":
            stats["fp"] += 1
            source_fp_event_ids.setdefault(outcome.source_feed, set()).add(outcome.event_id)
        else:
            stats["unlabelled"] += 1

    by_source = []
    for source, stats in sorted(source_stats.items()):
        known = stats["tp"] + stats["fp"]
        event_ids = source_event_ids[source]
        tp_event_ids = source_tp_event_ids.get(source, set())
        fp_event_ids = source_fp_event_ids.get(source, set())
        known_event_ids = tp_event_ids | fp_event_ids
        by_source.append({
            "source": source,
            **stats,
            "precision": round(stats["tp"] / known, 4) if known else None,
            "precision_95ci": wilson_interval(stats["tp"], known) if known else
            {"lower": None, "upper": None},
            "unique_fired_events": len(event_ids),
            "unique_known_events": len(known_event_ids),
            "unique_event_precision":
                round(len(tp_event_ids) / len(known_event_ids), 4)
                if known_event_ids else None,
        })

    confidence_counts = {
        level: sum(
            1 for label in labels_in_corpus.values()
            if label.get("label_confidence") == level
        )
        for level in ("low", "medium", "high")
    } if labels is not None else {}

    return {
        "manifest": manifest,
        "provenance": run_manifest(
            corpus_path,
            labels_path,
            rules_dir,
            rules_meta_path,
            settings={
                "validation_manifest": Path(manifest_path).name,
                "validation_manifest_sha256": file_manifest(manifest_path)["sha256"],
                "labels_supplied": labels_path is not None,
            },
        ),
        "corpus": {
            "records": len(corpus),
            "event_time_start": event_times[0] if event_times else None,
            "event_time_end": event_times[-1] if event_times else None,
            "labelled_records": len(known_label_ids),
            "unknown_label_records": len(unknown_label_ids),
            "label_confidence_counts": confidence_counts,
            "labelled_record_coverage":
                round(len(known_label_ids) / len(corpus_ids), 4) if corpus_ids else 0.0,
            "labels_outside_corpus": labels_outside_corpus,
            "detected_events_without_known_label": len(detected_unlabelled_ids),
            "label_source_available": labels is not None,
        },
        "outcomes": {
            "total": len(outcomes),
            "rules_loaded": len(rules),
            "matched_unique_events": len(matched_event_ids),
            "tp": disposition["TP"],
            "fp": disposition["FP"],
            "unlabelled": disposition["UNLABELLED"],
            "known_disposition_precision":
                round(disposition["TP"] / known_dispositions, 4)
                if known_dispositions else None,
            "known_disposition_precision_95ci":
                wilson_interval(disposition["TP"], known_dispositions)
                if known_dispositions else {"lower": None, "upper": None},
            "known_disposition_precision_missing_label_bounds":
                outcome_precision_unknown_bounds,
            "malicious_events_known": len(malicious_ids),
            "detected_malicious_events": len(detected_malicious_ids),
            "false_negative_events": len(false_negative_ids),
            "recall":
                round(recall, 4) if recall is not None else None,
            "recall_95ci":
                wilson_interval(len(detected_malicious_ids), len(malicious_ids))
                if malicious_ids else {"lower": None, "upper": None},
            "recall_warning": (
                small_sample_warning(len(malicious_ids))
                if malicious_ids else
                "No malicious labels; recall is not estimable."
            ),
            "event_level": {
                "known_malicious_events": len(malicious_ids),
                "known_benign_events": len(benign_ids),
                "detected_malicious_events": len(detected_malicious_ids),
                "detected_benign_events": len(detected_benign_ids),
                "missed_malicious_events": len(false_negative_ids),
                "undetected_benign_events": len(true_negative_ids),
                "precision": round(event_precision, 4)
                if event_precision is not None else None,
                "precision_95ci":
                    wilson_interval(
                        len(detected_malicious_ids), event_precision_denominator
                    )
                    if event_precision_denominator else
                    {"lower": None, "upper": None},
                "precision_missing_label_bounds": event_precision_unknown_bounds,
                "recall": round(recall, 4) if recall is not None else None,
                "recall_95ci":
                    wilson_interval(len(detected_malicious_ids), len(malicious_ids))
                    if malicious_ids else {"lower": None, "upper": None},
                "base_rate_sensitivity": _base_rate_sensitivity(
                    len(detected_malicious_ids),
                    len(false_negative_ids),
                    len(detected_benign_ids),
                    len(true_negative_ids),
                ),
            },
        },
        "by_source": by_source,
    }
