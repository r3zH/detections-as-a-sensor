PY ?= python3
VENV := .venv
BIN := $(VENV)/bin

.PHONY: help setup run generate detect analyze report test notebook clean neutrality-check

help:
	@echo "Targets:"
	@echo "  setup            Create .venv and install deps (only step needing network)"
	@echo "  run              End-to-end, offline: generate -> detect -> analyze -> report"
	@echo "  generate         (Re)generate the synthetic CloudTrail corpus into data/corpus/"
	@echo "  detect           Evaluate Sigma rules over the corpus -> out/outcomes.jsonl"
	@echo "  analyze          Build the five intel products -> out/products/"
	@echo "  report           Render out/report.md from the products"
	@echo "  test             Run the test suite"
	@echo "  notebook         Launch the demo notebook (needs 'notebook' extra)"
	@echo "  neutrality-check Fail if a brand name leaks into the core path"
	@echo "  clean            Remove generated artifacts (out/)"

setup:
	$(PY) -m venv $(VENV)
	$(BIN)/pip install --upgrade pip >/dev/null
	$(BIN)/pip install -r requirements.txt
	@echo "Setup done. Now run: make run"

run:
	$(BIN)/python -m das.cli run

generate:
	$(BIN)/python -m das.cli generate

detect:
	$(BIN)/python -m das.cli detect

analyze:
	$(BIN)/python -m das.cli analyze

report:
	$(BIN)/python -m das.cli report

test:
	$(BIN)/python -m pytest -q

notebook:
	$(BIN)/pip install matplotlib jupyter >/dev/null
	$(BIN)/jupyter notebook notebooks/inverted_loop.ipynb

neutrality-check:
	$(BIN)/python scripts/neutrality_check.py

clean:
	rm -rf out/*
	@echo "Cleaned out/"
