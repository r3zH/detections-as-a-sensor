PY ?= python3
VENV := .venv
BIN := $(VENV)/bin

.PHONY: help setup run generate detect analyze report validate test notebook paper clean neutrality-check

help:
	@echo "Targets:"
	@echo "  setup            Create .venv and install core deps (network required)"
	@echo "  run              End-to-end, offline: generate -> detect -> analyze -> report"
	@echo "  generate         (Re)generate the synthetic CloudTrail corpus into data/corpus/"
	@echo "  detect           Evaluate Sigma rules over the corpus -> out/outcomes.jsonl"
	@echo "  analyze          Build the five intel products -> out/products/"
	@echo "  report           Render out/report.md from the products"
	@echo "  validate DATA=... MANIFEST=... [LABELS=...] [RULES=...] [RULE_META=...]  Validate data"
	@echo "  test             Run the test suite"
	@echo "  notebook         Launch the demo notebook (needs 'notebook' extra)"
	@echo "  paper            Rebuild ../paper.pdf from ../paper.md (needs 'paper' extra)"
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

validate:
	@test -n "$(DATA)" || (echo "DATA=... is required" && exit 1)
	@test -n "$(MANIFEST)" || (echo "MANIFEST=... is required" && exit 1)
	$(BIN)/python -m das.cli validate --data "$(DATA)" --manifest "$(MANIFEST)" \
		$(if $(LABELS),--labels "$(LABELS)") \
		$(if $(RULES),--rules-dir "$(RULES)") \
		$(if $(RULE_META),--rules-meta "$(RULE_META)") \
		--output out/validation.json

test:
	$(BIN)/python -m pytest -q

notebook:
	$(BIN)/pip install matplotlib jupyter >/dev/null
	$(BIN)/jupyter notebook notebooks/inverted_loop.ipynb

paper:
	$(BIN)/python ../make_paper_pdf.py

neutrality-check:
	$(BIN)/python scripts/neutrality_check.py

clean:
	rm -rf out/*
	@echo "Cleaned out/"
