"""Bounded, optional AI assist for the analysis step.

The default is a deterministic, offline summarizer - no vendor API is required to
run this project. An optional, generic LLM adapter can be plugged in; it only ever
sees aggregated statistics (never raw events), and its output is validated so it
cannot introduce techniques or indicators that are not in the data.
"""
