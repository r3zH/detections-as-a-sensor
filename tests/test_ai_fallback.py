"""The AI summary step is deterministic and offline by default, and validates."""
from das.ai import summarize
from das.ai.llm_adapter import NullAdapter, get_adapter

COOC = {"n_sessions": 30, "n_harvester_sessions": 28, "harvester_share": 0.93,
        "representative_chain": ["Credential Access", "Discovery", "Collection"]}
PREV = {"identity_share": 0.61,
        "by_technique": [{"id": "T1087.004", "name": "Cloud Account Discovery", "tp": 120}]}


def test_default_is_deterministic_offline():
    a = summarize.summarize(COOC, PREV)
    b = summarize.summarize(COOC, PREV)
    assert a["generator"] == "deterministic"
    assert a["summary"] == b["summary"]  # stable, no key needed
    assert "T1087.004" in a["summary"]


def test_get_adapter_defaults_to_null(monkeypatch):
    monkeypatch.delenv("DAS_LLM", raising=False)
    assert isinstance(get_adapter(), NullAdapter)


def test_validation_rejects_invented_technique_ids():
    facts = summarize.build_facts(COOC, PREV)
    assert summarize.validate_summary("Activity maps to T1087.004 only.", facts)
    assert not summarize.validate_summary("Activity maps to T9999.999 (made up).", facts)
    assert not summarize.validate_summary("x" * 2000, facts)  # too long


def test_adapter_output_used_when_valid():
    class Good:
        name = "test"
        def summarize(self, facts):
            return "Opportunistic credential harvesting; see T1087.004."

    out = summarize.summarize(COOC, PREV, Good())
    assert out["generator"] == "llm:test"


def test_adapter_falls_back_when_invalid():
    class Bad:
        name = "test"
        def summarize(self, facts):
            return "Totally new technique T4242.000 and a fake IP 9.9.9.9."

    out = summarize.summarize(COOC, PREV, Bad())
    assert out["generator"] == "deterministic"
