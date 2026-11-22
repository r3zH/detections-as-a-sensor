"""Assemble the five intel products (+ the AI campaign summary) and persist them."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from .. import config as C
from ..ai import summarize as ai_summarize
from ..ai.llm_adapter import get_adapter
from ..dataset import generate
from ..detect import outcomes as outcomes_mod
from ..detect.rules_meta import load_rules_meta
from ..provenance import run_manifest
from . import baseline, cooccurrence, drift, gaps, prevalence, source_grading


def run_analysis() -> dict:
    corpus = generate.load_corpus()
    labels = generate.load_labels()
    outcomes = outcomes_mod.load_outcomes()
    meta = load_rules_meta()
    catalog = gaps.load_catalog()

    prev = prevalence.build(outcomes)
    cooc = cooccurrence.build(outcomes, campaign_labels=labels)
    grading = source_grading.build(outcomes, meta)
    gap = gaps.build(outcomes, corpus, labels, meta, catalog)
    dft = drift.build(outcomes, corpus, labels)
    baseline_result = baseline.build(outcomes)

    adapter = get_adapter()
    campaign = ai_summarize.summarize(cooc, prev, adapter)

    products = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "n_events": len(corpus),
            "n_outcomes": len(outcomes),
            "n_malicious_events": sum(1 for v in labels.values()
                                      if v.get("label") == "malicious"),
            "provenance": run_manifest(
                C.CORPUS_FILE,
                C.LABELS_FILE,
                C.RULES_DIR,
                C.RULES_META_FILE,
                settings={"analysis": "default"},
            ),
        },
        "prevalence": prev,
        "cooccurrence": cooc,
        "source_grading": grading,
        "gaps": gap,
        "drift": dft,
        "baseline": baseline_result,
        "campaign_summary": campaign,
    }
    return products


def write_products(products: dict) -> None:
    C.PRODUCTS_DIR.mkdir(parents=True, exist_ok=True)
    for name, payload in products.items():
        (C.PRODUCTS_DIR / f"{name}.json").write_text(json.dumps(payload, indent=2))
    (C.PRODUCTS_DIR / "all_products.json").write_text(json.dumps(products, indent=2))
