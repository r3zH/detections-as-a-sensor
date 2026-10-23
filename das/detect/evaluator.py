"""A small, transparent evaluator for a practical subset of Sigma.

Why not a SIEM backend: we want to run rules *offline* over raw CloudTrail JSON
and keep the "why did this fire" evidence for the downstream analysis. CloudTrail
Sigma rules reference native CloudTrail field names (dotted paths), so no field
mapping is needed. This reads standard Sigma YAML and supports what the bundled
rules use: field lists (OR), `|contains|startswith|endswith|re|all` modifiers,
`*`/`?` wildcards, and conditions with and/or/not, parentheses, `N of ...`,
`all of ...`, and `them`. It is intentionally not a full Sigma engine.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class SigmaRule:
    rule_id: str
    title: str
    detection: dict
    condition: str
    logsource: dict = field(default_factory=dict)
    path: str = ""

    @property
    def selection_ids(self) -> list[str]:
        return [k for k in self.detection.keys() if k != "condition"]


def load_rules(rules_dir: str | Path) -> list[SigmaRule]:
    rules: list[SigmaRule] = []
    for p in sorted(Path(rules_dir).glob("*.yml")):
        if p.name == "rules_meta.yml":
            continue
        doc = yaml.safe_load(p.read_text())
        if not doc or "detection" not in doc:
            continue
        det = doc["detection"]
        rules.append(SigmaRule(
            rule_id=str(doc.get("id") or p.stem),
            title=doc.get("title", p.stem),
            detection=det,
            condition=str(det.get("condition", " or ".join(
                k for k in det if k != "condition"))),
            logsource=doc.get("logsource", {}),
            path=str(p),
        ))
    return rules


# --- field + value matching -------------------------------------------------
def _dotted_get(event: dict, path: str):
    cur = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _wildcard_regex(target: str) -> str:
    out = []
    for ch in str(target):
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def _scalar_match(value, mods: list[str], target) -> bool:
    if value is None:
        return False
    sval = str(value)
    if "re" in mods:
        return re.search(str(target), sval, re.IGNORECASE) is not None
    base = _wildcard_regex(target)
    if "contains" in mods:
        pattern = f".*{base}.*"
    elif "startswith" in mods:
        pattern = f"{base}.*"
    elif "endswith" in mods:
        pattern = f".*{base}"
    else:
        pattern = base
    return re.fullmatch(pattern, sval, re.IGNORECASE) is not None


def _field_match(event: dict, key: str, target) -> bool:
    parts = key.split("|")
    field_path, mods = parts[0], parts[1:]
    value = _dotted_get(event, field_path)
    if isinstance(target, list):
        if "all" in mods:
            return all(_scalar_match(value, mods, t) for t in target)
        return any(_scalar_match(value, mods, t) for t in target)
    return _scalar_match(value, mods, target)


def _selection_match(event: dict, sel) -> bool:
    # A selection is a map (AND of fields) or a list of maps (OR of maps),
    # or a list of plain keywords (substring search across event values).
    if isinstance(sel, dict):
        return all(_field_match(event, k, v) for k, v in sel.items())
    if isinstance(sel, list):
        if all(isinstance(item, dict) for item in sel):
            return any(_selection_match(event, item) for item in sel)
        hay = " ".join(str(v) for v in _flatten_values(event)).lower()
        return any(str(kw).lower() in hay for kw in sel)
    return False


def _flatten_values(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _flatten_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _flatten_values(v)
    else:
        yield obj


# --- condition expression parsing ------------------------------------------
class _CondParser:
    def __init__(self, tokens: list[str], sel_results: dict[str, bool],
                 sel_ids: list[str]):
        self.toks = tokens
        self.i = 0
        self.sel = sel_results
        self.ids = sel_ids

    def _peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _next(self):
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def parse(self) -> bool:
        return self._expr()

    def _expr(self) -> bool:
        val = self._term()
        while self._peek() == "or":
            self._next()
            val = self._term() or val
        return val

    def _term(self) -> bool:
        val = self._factor()
        while self._peek() == "and":
            self._next()
            val = self._factor() and val
        return val

    def _factor(self) -> bool:
        tok = self._peek()
        if tok == "not":
            self._next()
            return not self._factor()
        if tok == "(":
            self._next()
            val = self._expr()
            if self._peek() == ")":
                self._next()
            return val
        if tok in ("1", "all"):
            return self._quantifier()
        # bare identifier
        self._next()
        return self._resolve_ids(tok)

    def _quantifier(self) -> bool:
        quant = self._next()            # '1' or 'all'
        if self._peek() == "of":
            self._next()
        pattern = self._next()          # 'them' or an id glob
        if pattern == "them":
            matched = [self.sel.get(i, False) for i in self.ids]
        else:
            ids = [i for i in self.ids if fnmatch.fnmatch(i, pattern)]
            matched = [self.sel.get(i, False) for i in ids]
        return all(matched) if quant == "all" else any(matched)

    def _resolve_ids(self, name: str) -> bool:
        if "*" in name or "?" in name:
            ids = [i for i in self.ids if fnmatch.fnmatch(i, name)]
            return any(self.sel.get(i, False) for i in ids)
        return self.sel.get(name, False)


def _tokenize(condition: str) -> list[str]:
    spaced = condition.replace("(", " ( ").replace(")", " ) ")
    return [t for t in spaced.split() if t]


def rule_matches(rule: SigmaRule, event: dict) -> bool:
    sel_results = {sid: _selection_match(event, rule.detection[sid])
                   for sid in rule.selection_ids}
    tokens = _tokenize(rule.condition)
    if not tokens:
        return any(sel_results.values())
    return _CondParser(tokens, sel_results, rule.selection_ids).parse()
