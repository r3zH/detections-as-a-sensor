"""End-to-end: the inverted loop produces the expected intelligence products."""
from dataclasses import asdict

import pytest

from das.analysis import cooccurrence, drift, gaps, prevalence, source_grading
from das.dataset import generate
from das.detect.outcomes import run_detection
from das.detect.rules_meta import load_rules_meta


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


def test_drift_detects_decay_and_novelty(pipeline):
    events, labels, outs, _ = pipeline
    dft = drift.build(outs, events, labels)
    assert any(d["rule_id"] == "cryptomining-runinstances" for d in dft["decayed_rules"])
    novel = {n["event_name"] for n in dft["novel_activity"]}
    assert "GetObject" in novel and "GetPasswordData" in novel
