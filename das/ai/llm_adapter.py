"""Optional, generic LLM adapter for the summary step.

This is NOT required to run the project - the default summarizer is deterministic
and offline. The interface is intentionally provider-agnostic: implement
`.summarize(facts) -> str` for whatever LLM you use. A Claude implementation is
included as one example; it is imported lazily and only used if you opt in by
setting DAS_LLM=claude and providing credentials.

Vendor neutrality: no provider is wired in by default; the talk/paper describe
this step as "an LLM", and the pipeline runs fully without one.
"""
from __future__ import annotations

import json
import os

PROMPT = (
    "You are a CTI analyst. Using ONLY the aggregated statistics in the JSON below, "
    "write 2-3 sentences characterising the activity for a threat-intel reader. "
    "Do not invent indicators, IP addresses, actor names, or ATT&CK technique IDs "
    "that are not present in the data.\n\nDATA:\n{facts}"
)


class NullAdapter:
    """Returns nothing -> pipeline uses the deterministic summary."""
    name = "null"

    def summarize(self, facts: dict) -> str | None:
        return None


class ClaudeAdapter:
    """Example adapter using the official Anthropic SDK. Imported lazily so the
    project has no hard dependency on it. Only aggregated `facts` are sent."""
    name = "claude"

    def __init__(self, model: str | None = None):
        self.model = model or os.environ.get("DAS_LLM_MODEL")
        if not self.model:
            raise ValueError(
                "Set DAS_LLM_MODEL to a model available to your Anthropic account"
            )

    def summarize(self, facts: dict) -> str | None:
        import anthropic  # lazy; only needed if this adapter is selected
        client = anthropic.Anthropic()  # resolves credentials from the environment
        resp = client.messages.create(
            model=self.model,
            max_tokens=512,  # deliberately short output
            messages=[{"role": "user",
                       "content": PROMPT.format(facts=json.dumps(facts, indent=2))}],
        )
        if getattr(resp, "stop_reason", None) == "refusal":
            return None
        return "".join(b.text for b in resp.content if b.type == "text")


def get_adapter():
    """Select an adapter from the environment. Defaults to NullAdapter (offline)."""
    choice = os.environ.get("DAS_LLM", "").lower()
    if choice == "claude":
        return ClaudeAdapter()
    if choice in {"", "null"}:
        return NullAdapter()
    raise ValueError(f"Unsupported DAS_LLM adapter: {choice!r}")
