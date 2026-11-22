"""External dataset validation must preserve provenance and unknown labels."""
import json

import pytest

from das.dataset.loaders import load_cloudtrail_path, load_external_labels
from das.dataset.validation import (
    load_manifest,
    validate_dataset,
    wilson_interval,
)
from das.provenance import file_manifest
from das import config as C
from das.provenance import run_manifest


def _cloudtrail_event(event_id: str, event_name: str = "GetCallerIdentity") -> dict:
    return {
        "eventID": event_id,
        "eventTime": "2026-01-01T00:00:00Z",
        "eventSource": "sts.amazonaws.com",
        "eventName": event_name,
        "awsRegion": "eu-west-1",
        "sourceIPAddress": "203.0.113.1",
        "recipientAccountId": "100000000001",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "validation-user",
            "arn": "arn:aws:iam::100000000001:user/validation-user",
        },
    }


def test_external_unknown_label_is_not_false_positive(tmp_path):
    data = tmp_path / "corpus.jsonl"
    labels = tmp_path / "labels.jsonl"
    manifest = tmp_path / "manifest.json"

    data.write_text(json.dumps(_cloudtrail_event("evt-unknown")) + "\n")
    labels.write_text(json.dumps({
        "event_id": "evt-unknown",
        "label": "unknown",
        "label_source": "analyst-review",
        "label_confidence": "low",
    }) + "\n")
    manifest.write_text(json.dumps({
        "name": "Independent validation fixture",
        "source": "Test fixture",
        "license": "Test-only",
        "collection_period": "2026-01-01",
        "label_method": "Independent analyst review",
        "label_scope": "One event",
    }))

    report = validate_dataset(data, manifest, labels)
    assert report["outcomes"]["unlabelled"] == 1
    assert report["outcomes"]["tp"] == 0
    assert report["outcomes"]["fp"] == 0
    assert report["outcomes"]["known_disposition_precision"] is None


def test_external_label_loader_rejects_invalid_disposition(tmp_path):
    labels = tmp_path / "labels.jsonl"
    labels.write_text(json.dumps({
        "event_id": "evt-invalid",
        "label": "maybe",
    }) + "\n")
    with pytest.raises(ValueError, match="malicious, benign, or unknown"):
        load_external_labels(labels)


def test_external_label_loader_rejects_duplicates_and_invalid_confidence(tmp_path):
    labels = tmp_path / "labels.jsonl"
    rec = {"event_id": "evt-duplicate", "label": "malicious"}
    labels.write_text(json.dumps(rec) + "\n" + json.dumps(rec) + "\n")
    with pytest.raises(ValueError, match="Duplicate external label"):
        load_external_labels(labels)

    labels.write_text(json.dumps({
        "event_id": "evt-confidence",
        "label": "malicious",
        "label_confidence": "certain",
    }) + "\n")
    with pytest.raises(ValueError, match="Label confidence"):
        load_external_labels(labels)


def test_validation_manifest_requires_provenance(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"name": "Incomplete"}))
    with pytest.raises(ValueError, match="missing required fields"):
        load_manifest(manifest)


def test_validation_manifest_rejects_empty_required_values(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({
        "name": "Validation fixture",
        "source": "Test fixture",
        "license": " ",
        "collection_period": "2026-01-01",
        "label_method": "Fixture labels",
        "label_scope": "One event",
    }))
    with pytest.raises(ValueError, match="non-empty strings: license"):
        load_manifest(manifest)


def test_cloudtrail_loader_rejects_empty_malformed_and_duplicate_data(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="No CloudTrail records"):
        load_cloudtrail_path(empty)

    malformed = tmp_path / "malformed.json"
    malformed.write_text(json.dumps([_cloudtrail_event("valid"), "not an event"]))
    with pytest.raises(ValueError, match="record 2 must be a JSON object"):
        load_cloudtrail_path(malformed)

    missing_time = tmp_path / "missing-time.json"
    event_without_time = _cloudtrail_event("missing-time")
    del event_without_time["eventTime"]
    missing_time.write_text(json.dumps(event_without_time))
    with pytest.raises(ValueError, match="lacks a valid eventTime"):
        load_cloudtrail_path(missing_time)

    duplicate = tmp_path / "duplicate.jsonl"
    record = _cloudtrail_event("duplicate")
    duplicate.write_text(json.dumps(record) + "\n" + json.dumps(record) + "\n")
    with pytest.raises(ValueError, match="duplicate eventID"):
        load_cloudtrail_path(duplicate)


def test_validation_manifest_contains_dataset_and_rule_hashes(tmp_path):
    data = tmp_path / "corpus.jsonl"
    labels = tmp_path / "labels.jsonl"
    manifest = tmp_path / "manifest.json"
    data.write_text(json.dumps(_cloudtrail_event("evt-manifest")) + "\n")
    labels.write_text(json.dumps({
        "event_id": "evt-manifest",
        "label": "unknown",
    }) + "\n")
    manifest.write_text(json.dumps({
        "name": "Provenance fixture",
        "source": "Test fixture",
        "license": "Test-only",
        "collection_period": "2026-01-01",
        "label_method": "Fixture labels",
        "label_scope": "One event",
    }))

    report = validate_dataset(data, manifest, labels)
    inputs = report["provenance"]["inputs"]
    assert inputs["corpus"]["sha256"]
    assert inputs["labels"]["sha256"]
    assert inputs["rules"]["sha256"]
    assert inputs["rule_provenance"]["sha256"]
    assert report["provenance"]["evaluator"] == "das-sigma-subset-v1"
    assert str(tmp_path) not in json.dumps(report)


def test_validation_accepts_custom_rule_set_and_provenance(tmp_path):
    data = tmp_path / "corpus.jsonl"
    labels = tmp_path / "labels.jsonl"
    manifest = tmp_path / "manifest.json"
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    rules_meta = rules_dir / "meta.yml"
    (rules_dir / "custom.yml").write_text(
        "title: Custom validation rule\n"
        "id: custom-validation-rule\n"
        "logsource:\n  product: aws\n"
        "detection:\n"
        "  selection:\n"
        "    eventName: GetCallerIdentity\n"
        "  condition: selection\n"
    )
    rules_meta.write_text(
        "custom-validation-rule:\n"
        "  source: ValidationSource\n"
        "  attack:\n"
        "    id: T1078.004\n"
        "    name: Valid Accounts\n"
        "    tactic: Initial Access\n"
    )
    data.write_text(json.dumps(_cloudtrail_event("evt-custom")) + "\n")
    labels.write_text(json.dumps({
        "event_id": "evt-custom",
        "label": "malicious",
    }) + "\n")
    manifest.write_text(json.dumps({
        "name": "Custom rule fixture",
        "source": "Test fixture",
        "license": "Test-only",
        "collection_period": "2026-01-01",
        "label_method": "Fixture labels",
        "label_scope": "One event",
    }))

    report = validate_dataset(data, manifest, labels, rules_dir, rules_meta)
    assert report["outcomes"]["tp"] == 1
    assert report["by_source"][0]["source"] == "ValidationSource"
    assert report["provenance"]["inputs"]["rules"]["path"] == rules_dir.name


def test_wilson_interval_is_bounded():
    assert wilson_interval(0, 0) == {"lower": None, "upper": None}
    interval = wilson_interval(5, 10)
    assert 0 <= interval["lower"] <= interval["upper"] <= 1


def test_file_manifest_hash_changes_when_input_changes(tmp_path):
    source = tmp_path / "input.jsonl"
    source.write_text('{"eventID":"one"}\n')
    first = file_manifest(source)
    source.write_text('{"eventID":"two"}\n')
    second = file_manifest(source)
    assert first["sha256"] != second["sha256"]
    assert first["files"][0]["size_bytes"] == second["files"][0]["size_bytes"]
    assert first["path"] == source.name


def test_generator_seed_is_recorded_only_for_bundled_corpus(tmp_path):
    external = tmp_path / "external.jsonl"
    external.write_text("{}\n")
    default_manifest = run_manifest(
        C.CORPUS_FILE,
        C.LABELS_FILE,
        C.RULES_DIR,
        C.RULES_META_FILE,
    )
    external_manifest = run_manifest(
        external,
        None,
        C.RULES_DIR,
        C.RULES_META_FILE,
    )
    assert default_manifest["generator_seed"] == C.SEED
    assert external_manifest["generator_seed"] is None


def test_validation_reports_event_level_false_negatives_and_label_coverage(tmp_path):
    data = tmp_path / "corpus.jsonl"
    labels = tmp_path / "labels.jsonl"
    manifest = tmp_path / "manifest.json"
    events = [
        _cloudtrail_event("evt-malicious-detected"),
        _cloudtrail_event("evt-benign-detected"),
        _cloudtrail_event("evt-malicious-missed", event_name="GetPasswordData"),
        _cloudtrail_event("evt-unknown-detected"),
    ]
    data.write_text("".join(json.dumps(event) + "\n" for event in events))
    label_rows = [
        {"event_id": "evt-malicious-detected", "label": "malicious"},
        {"event_id": "evt-benign-detected", "label": "benign"},
        {"event_id": "evt-malicious-missed", "label": "malicious"},
        {"event_id": "evt-unknown-detected", "label": "unknown"},
        {"event_id": "not-in-corpus", "label": "malicious"},
    ]
    labels.write_text("".join(json.dumps(label) + "\n" for label in label_rows))
    manifest.write_text(json.dumps({
        "name": "Independent validation fixture",
        "source": "Test fixture",
        "license": "Test-only",
        "collection_period": "2026-01-01",
        "label_method": "Independent fixture labels",
        "label_scope": "Four events",
    }))

    report = validate_dataset(data, manifest, labels)
    event_level = report["outcomes"]["event_level"]
    assert event_level["known_malicious_events"] == 2
    assert event_level["known_benign_events"] == 1
    assert event_level["missed_malicious_events"] == 1
    assert event_level["recall"] == 0.5
    assert report["corpus"]["labelled_record_coverage"] == 0.75
    assert report["corpus"]["labels_outside_corpus"] == ["not-in-corpus"]
    assert report["corpus"]["detected_events_without_known_label"] == 1
    assert report["outcomes"]["event_level"]["precision_missing_label_bounds"]["lower"] <= \
        report["outcomes"]["event_level"]["precision_missing_label_bounds"]["upper"]
    scenarios = report["outcomes"]["event_level"]["base_rate_sensitivity"]["scenarios"]
    assert scenarios[0]["expected_precision"] < scenarios[-1]["expected_precision"]


def test_base_rate_sensitivity_requires_both_classes(tmp_path):
    data = tmp_path / "corpus.jsonl"
    labels = tmp_path / "labels.jsonl"
    manifest = tmp_path / "manifest.json"
    data.write_text(json.dumps(_cloudtrail_event("evt-one")) + "\n")
    labels.write_text(json.dumps({
        "event_id": "evt-one",
        "label": "malicious",
        "label_confidence": "high",
    }) + "\n")
    manifest.write_text(json.dumps({
        "name": "Single-class validation fixture",
        "source": "Test fixture",
        "license": "Test-only",
        "collection_period": "2026-01-01",
        "label_method": "Independent fixture labels",
        "label_scope": "One event",
    }))

    report = validate_dataset(data, manifest, labels)
    sensitivity = report["outcomes"]["event_level"]["base_rate_sensitivity"]
    assert sensitivity["available"] is False
    assert report["corpus"]["label_confidence_counts"]["high"] == 1
