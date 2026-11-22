"""End-to-end: the inverted loop produces the expected intelligence products."""
from dataclasses import asdict

import pytest

from das.analysis import (
    baseline,
    cooccurrence,
    drift,
    gaps,
    prevalence,
    source_grading,
)
from das.analysis.statistics import dedupe_events, wilson_interval
from das.dataset import generate
from das.detect.outcomes import run_detection
from das.detect.rules_meta import load_rules_meta
from das.analysis import products as products_module


@pytest.fixture(scope="module")
def pipeline():
    events, labels_list = generate.build_corpus()
    labels = {l["event_id"]: l for l in labels_list}
    outs = [asdict(o) for o in run_detection(events, labels)]
    meta = load_rules_meta()
    return events, labels, outs, meta


def test_detection_has_tp_and_fp(pipeline):
    _, _, outs, _ = pipeline
    assert any(o["disposition"] == "TP" for o in outs)
    assert any(o["disposition"] == "FP" for o in outs)


def test_synthetic_access_keys_are_unmistakably_noncredential_ids(pipeline):
    events, _, _, _ = pipeline
    access_keys = [
        event["userIdentity"]["accessKeyId"]
        for event in events
        if event.get("userIdentity", {}).get("accessKeyId")
    ]
    assert access_keys
    assert all(key.startswith("SYNTHETICKEY") for key in access_keys)


def test_prevalence_identity_dominates(pipeline):
    _, _, outs, _ = pipeline
    prev = prevalence.build(outs)
    assert prev["identity_share"] > 0.5
    assert prev["by_technique"][0]["tp"] > 0


def test_harvester_cluster_reconstructed(pipeline):
    _, _, outs, _ = pipeline
    cooc = cooccurrence.build(outs)
    assert cooc["n_harvester_sessions"] >= 20
    assert "Discovery" in cooc["representative_chain"]


def test_clustering_does_not_use_campaign_labels(pipeline):
    _, _, outs, _ = pipeline
    baseline = cooccurrence.build(outs)

    relabelled = [dict(o) for o in outs]
    for i, outcome in enumerate(relabelled):
        outcome["campaign_id"] = f"external-{i}"
        outcome["session_key"] = f"forged-{i}"

    changed = cooccurrence.build(relabelled)
    assert changed["n_sessions"] == baseline["n_sessions"]
    assert changed["n_harvester_sessions"] == baseline["n_harvester_sessions"]
    assert changed["representative_chain"] == baseline["representative_chain"]


def test_observable_sessions_do_not_merge_unidentified_events():
    outcomes = [
        {
            "disposition": "TP",
            "event_id": f"unidentified-{index}",
            "event_time": f"2026-01-01T00:0{index}:00Z",
            "account_id": "?",
            "access_key_id": "",
            "source_ip": "?",
            "principal": "?",
            "principal_type": "?",
        }
        for index in (1, 2)
    ]

    assert len(cooccurrence.observable_sessions(outcomes)) == 2


def test_observable_session_key_distinguishes_principal_types():
    outcomes = [
        {
            "disposition": "TP",
            "event_id": "event-1",
            "event_time": "2026-01-01T00:00:00Z",
            "account_id": "account-1",
            "access_key_id": "key-1",
            "source_ip": "203.0.113.1",
            "principal": "principal-1",
            "principal_type": principal_type,
        }
        for principal_type in ("IAMUser", "AssumedRole")
    ]

    sessions = cooccurrence.observable_sessions(outcomes)
    assert len(sessions) == 2
    assert len(set(sessions)) == 2


@pytest.mark.parametrize("gap", [0, -1, True])
def test_observable_sessions_reject_invalid_gap(gap):
    with pytest.raises(ValueError, match="positive integer"):
        cooccurrence.observable_sessions([], gap_minutes=gap)


def test_campaign_labels_are_evaluation_only(pipeline):
    _, labels, outs, _ = pipeline
    evaluation = cooccurrence.evaluate_campaign_labels(outs, labels)
    assert evaluation["labels_used_for_evaluation_only"] is True
    assert evaluation["n_observed_sessions"] >= 20


def test_source_grading_spread(pipeline):
    _, _, outs, meta = pipeline
    grading = source_grading.build(outs, meta)
    by = {s["source"]: s for s in grading["by_source"]}
    assert by["Feed-C"]["precision"] < 0.25          # noisy feed
    assert by["Feed-A"]["grade"] == "A"              # high-fidelity feed
    assert "secrets-access" in by["Feed-B"]["rules_silent"]


def test_gaps_flag_uncovered_credential_theft(pipeline):
    events, labels, outs, meta = pipeline
    gap = gaps.build(outs, events, labels, meta)
    high = [p for p in gap["pirs"] if p["priority"] == "HIGH"]
    assert any(p["technique_id"] == "T1552.004" for p in high)


def test_gap_evidence_counts_unique_events_not_rule_matches(pipeline):
    corpus = [
        {"eventID": "mal-1", "eventName": "GetPasswordData"},
        {"eventID": "mal-2", "eventName": "GetPasswordData"},
        {"eventID": "benign-1", "eventName": "GetPasswordData"},
    ]
    labels = {
        "mal-1": {"label": "malicious"},
        "mal-2": {"label": "malicious"},
        "benign-1": {"label": "benign"},
    }
    outcome = {
        "event_id": "benign-1",
        "attack_id": "T1552.004",
        "disposition": "FP",
    }
    meta = {
        "rule-1": {"attack": {"id": "T1552.004"}},
    }
    catalog = [{
        "id": "T1552.004",
        "name": "Unsecured Credentials - Private Keys",
        "tactic": "Credential Access",
        "indicators": ["GetPasswordData"],
    }]
    before = gaps.build([outcome], corpus, labels, meta, catalog)
    after = gaps.build(
        [outcome, dict(outcome, rule_id="duplicate-rule")],
        corpus,
        labels,
        meta,
        catalog,
    )
    assert before["pirs"][0]["malicious_evidence"] == 2
    assert before["pirs"][0]["fires"] == after["pirs"][0]["fires"] == 1


def test_drift_detects_decay_and_novelty(pipeline):
    events, labels, outs, _ = pipeline
    dft = drift.build(outs, events, labels)
    assert any(d["rule_id"] == "cryptomining-runinstances" for d in dft["decayed_rules"])
    novel = {n["event_name"] for n in dft["novel_activity"]}
    assert "GetObject" in novel and "GetPasswordData" in novel


def test_duplicate_rule_matches_do_not_inflate_unique_event_precision(pipeline):
    _, _, outs, _ = pipeline
    prev = prevalence.build(outs)
    first = dict(outs[0])
    duplicate_outcomes = [first, dict(first, rule_id="duplicate-rule")]
    duplicate_prev = prevalence.build(duplicate_outcomes)
    assert duplicate_prev["totals"]["unique_known_events"] == 1
    assert duplicate_prev["totals"]["known_outcomes"] == 2
    assert prev["totals"]["unique_event_precision"] is not None
    assert prev["totals"]["outcome_precision_95ci"]["lower"] is not None
    assert prev["totals"]["unique_event_precision_95ci"]["lower"] is not None


def test_prevalence_preserves_multiple_technique_mappings_per_event():
    outcomes = [
        {
            "event_id": "multi-tech-event",
            "disposition": "TP",
            "attack_id": "T1000",
            "attack_name": "Identity Technique",
            "tactic": "Discovery",
            "account_id": "account-1",
        },
        {
            "event_id": "multi-tech-event",
            "disposition": "TP",
            "attack_id": "T2000",
            "attack_name": "Non-identity Technique",
            "tactic": "Collection",
            "account_id": "account-1",
        },
    ]

    prevalence_result = prevalence.build(outcomes)
    by_id = {technique["id"]: technique for technique in
             prevalence_result["by_technique"]}
    assert by_id["T1000"]["tp"] == by_id["T2000"]["tp"] == 1
    assert prevalence_result["totals"]["unique_tp_events"] == 1
    assert prevalence_result["identity_share"] == 0.5
    assert prevalence_result["unique_event_identity_share"] == 1.0


def test_prevalence_reports_but_excludes_unlabelled_outcomes():
    result = prevalence.build([{
        "event_id": "unlabelled-event",
        "disposition": "UNLABELLED",
        "attack_id": "unknown",
        "attack_name": "Unmapped",
        "tactic": "Unknown",
    }])

    assert result["totals"]["unlabelled_outcomes"] == 1
    assert result["totals"]["unlabelled_events"] == 1
    assert result["totals"]["tp"] == result["totals"]["fp"] == 0
    assert result["totals"]["precision"] is None


def test_duplicate_event_deduplication_preserves_matching_rules(pipeline):
    _, _, outs, _ = pipeline
    tp = [outcome for outcome in outs if outcome["disposition"] == "TP"]
    duplicate = dict(tp[0])
    duplicated = [duplicate, dict(duplicate, rule_id="second-rule")]
    unique = dedupe_events(duplicated)
    assert len(unique) == 1
    assert unique[0]["_rule_matches"] == 2
    assert set(unique[0]["_matching_rules"]) == {"second-rule", duplicate["rule_id"]}


def test_source_grading_has_environment_scope_and_intervals(pipeline):
    _, _, outs, meta = pipeline
    grading = source_grading.build(outs, meta)
    for source in grading["by_source"]:
        assert "environment-specific" in source["scope"]
        assert source["unique_known_events"] >= 0
        assert source["precision_95ci"]["lower"] is not None


def test_source_grading_excludes_unlabelled_outcomes_from_precision():
    outcomes = [
        {
            "source_feed": "Feed-X",
            "rule_id": "rule-x",
            "event_id": "event-tp",
            "disposition": "TP",
        },
        {
            "source_feed": "Feed-X",
            "rule_id": "rule-x",
            "event_id": "event-fp",
            "disposition": "FP",
        },
        {
            "source_feed": "Feed-X",
            "rule_id": "rule-x",
            "event_id": "event-unknown",
            "disposition": "UNLABELLED",
        },
    ]

    source = source_grading.build(outcomes, {})["by_source"][0]
    rule = source_grading.build(outcomes, {})["by_rule"][0]
    assert source["fires"] == 3
    assert source["false_positives"] == 1
    assert source["unlabelled"] == 1
    assert source["precision"] == 0.5
    assert rule["precision"] == 0.5

    only_unknown = source_grading.build([outcomes[-1]], {})["by_source"][0]
    assert only_unknown["false_positives"] == 0
    assert only_unknown["precision"] is None
    assert only_unknown["grade"] == "N/A"


def test_drift_result_states_cause_is_unconfirmed(pipeline):
    events, labels, outs, _ = pipeline
    dft = drift.build(outs, events, labels)
    assert dft["scope"].startswith("change signal only")
    assert dft["calibration"]["decay_min_early_true_positives"] >= 1
    assert dft["decayed_rules"][0]["confirmation_required"] is True
    no_evidence = drift.build(
        outs,
        events,
        labels,
        min_recent_window_events=len(events) + 1,
    )
    assert no_evidence["decayed_rules"] == []


def test_raw_volume_baseline_is_available(pipeline):
    _, _, outs, _ = pipeline
    control = baseline.build(outs)
    assert control["name"] == "raw-rule-volume"
    assert control["raw_volume"]


def test_wilson_interval_is_bounded():
    interval = wilson_interval(310, 1693)
    assert 0 <= interval["lower"] <= interval["upper"] <= 1


@pytest.mark.parametrize(
    ("successes", "total", "z"),
    [(-1, 2, 1.96), (3, 2, 1.96), (1.5, 2, 1.96), (0, 0, 0)],
)
def test_wilson_interval_rejects_invalid_inputs(successes, total, z):
    with pytest.raises(ValueError):
        wilson_interval(successes, total, z)


def test_ai_adapter_cannot_change_analytical_products(pipeline, monkeypatch):
    events, labels, outs, meta = pipeline
    monkeypatch.setattr(generate, "load_corpus", lambda: events)
    monkeypatch.setattr(generate, "load_labels", lambda: labels)
    monkeypatch.setattr(
        "das.analysis.products.outcomes_mod.load_outcomes",
        lambda: outs,
    )
    monkeypatch.setattr(
        "das.analysis.products.load_rules_meta",
        lambda: meta,
    )

    class Adapter:
        name = "test"

        def __init__(self, summary):
            self.summary = summary

        def summarize(self, facts):
            return self.summary

    monkeypatch.setattr(
        products_module,
        "get_adapter",
        lambda: Adapter("Summary A: T1087.004."),
    )
    with_adapter_a = products_module.run_analysis()
    monkeypatch.setattr(
        products_module,
        "get_adapter",
        lambda: Adapter("Summary B: T1087.004."),
    )
    with_adapter_b = products_module.run_analysis()

    for product in (
        "prevalence",
        "cooccurrence",
        "source_grading",
        "gaps",
        "drift",
        "baseline",
    ):
        assert with_adapter_a[product] == with_adapter_b[product]
    assert with_adapter_a["campaign_summary"]["summary"] != \
        with_adapter_b["campaign_summary"]["summary"]
