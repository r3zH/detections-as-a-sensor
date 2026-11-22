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


def load_rules(
    rules_dir: str | Path,
    metadata_path: str | Path | None = None,
) -> list[SigmaRule]:
    rules: list[SigmaRule] = []
    rule_ids: set[str] = set()
    metadata_file = Path(metadata_path).resolve() if metadata_path else None
    for p in sorted(Path(rules_dir).glob("*.yml")):
        if p.name == "rules_meta.yml" or (
            metadata_file is not None and p.resolve() == metadata_file
        ):
            continue
        doc = yaml.safe_load(p.read_text())
        if not isinstance(doc, dict):
            raise ValueError(f"Rule file must contain a YAML mapping: {p}")
        if "detection" not in doc:
            raise ValueError(f"Rule file is missing detection section: {p}")
        det = doc["detection"]
        if not isinstance(det, dict):
            raise ValueError(f"Rule detection section must be a mapping: {p}")
        selections = [key for key in det if key != "condition"]
        if not selections:
            raise ValueError(f"Rule has no detection selections: {p}")
        condition = det.get("condition")
        if not isinstance(condition, str) or not condition.strip():
            raise ValueError(f"Rule has no valid condition: {p}")
        rule_id = str(doc.get("id") or p.stem)
        if rule_id in rule_ids:
            raise ValueError(f"Duplicate rule id {rule_id!r}: {p}")
        rule_ids.add(rule_id)
        title = doc.get("title", p.stem)
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f"Rule has no valid title: {p}")
        rules.append(SigmaRule(
            rule_id=rule_id,
            title=title,
            detection=det,
            condition=condition,
            logsource=doc.get("logsource", {}),
            path=str(p),
        ))
    if not rules:
        raise ValueError(f"No .yml detection rules found in {rules_dir}")
    for rule in rules:
        _validate_rule(rule)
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


def _validate_field(field: str, target) -> None:
    parts = field.split("|")
    field_path, modifiers = parts[0], parts[1:]
    supported = {"contains", "startswith", "endswith", "re", "all"}
    unsupported = set(modifiers) - supported
    if unsupported:
        raise ValueError(
            "Unsupported Sigma modifier(s): " + ", ".join(sorted(unsupported)))
    if not field_path or len(set(modifiers)) != len(modifiers):
        raise ValueError(f"Invalid Sigma field or duplicate modifiers: {field}")
    operators = set(modifiers) & {"contains", "startswith", "endswith", "re"}
    if len(operators) > 1:
        raise ValueError(f"Conflicting Sigma modifiers: {field}")
    targets = target if isinstance(target, list) else [target]
    if not targets or any(
        value is None or not isinstance(value, (str, int, float, bool))
        for value in targets
    ):
        raise ValueError(f"Unsupported Sigma field value for {field}")
    if "all" in modifiers and not isinstance(target, list):
        raise ValueError(f"Sigma |all modifier requires a list value: {field}")
    if "re" in modifiers:
        for value in targets:
            try:
                re.compile(str(value), re.IGNORECASE)
            except re.error as error:
                raise ValueError(f"Invalid Sigma regular expression for {field}") \
                    from error


def _validate_selection(selection) -> None:
    if isinstance(selection, dict):
        if not selection:
            raise ValueError("Sigma selections must not be empty")
        for field, target in selection.items():
            if not isinstance(field, str):
                raise ValueError("Sigma selection field names must be strings")
            _validate_field(field, target)
        return
    if isinstance(selection, list):
        if not selection:
            raise ValueError("Sigma selections must not be empty")
        if all(isinstance(item, dict) for item in selection):
            for item in selection:
                _validate_selection(item)
            return
        if any(isinstance(item, dict) for item in selection) or any(
            item is None or not isinstance(item, (str, int, float, bool))
            for item in selection
        ):
            raise ValueError("Unsupported Sigma keyword selection")
        return
    raise ValueError("Sigma selections must be mappings or lists")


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
    _validate_field(key, target)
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
        if self._peek() is None:
            raise ValueError("Unexpected end of Sigma condition")
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def parse(self) -> bool:
        if not self.toks:
            raise ValueError("Sigma condition must not be empty")
        result = self._expr()
        if self._peek() is not None:
            raise ValueError(f"Unexpected token in Sigma condition: {self._peek()}")
        return result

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
        if tok is None:
            raise ValueError("Unexpected end of Sigma condition")
        if tok == "not":
            self._next()
            return not self._factor()
        if tok == "(":
            self._next()
            val = self._expr()
            if self._peek() != ")":
                raise ValueError("Unclosed parenthesis in Sigma condition")
            self._next()
            return val
        if tok == "all" or tok.isdigit():
            return self._quantifier()
        if tok in (")", "and", "or", "of"):
            raise ValueError(f"Unexpected token in Sigma condition: {tok}")
        # bare identifier
        self._next()
        return self._resolve_ids(tok)

    def _quantifier(self) -> bool:
        token = self._next()
        quant = "all" if token == "all" else int(token)
        if quant != "all" and quant < 1:
            raise ValueError("Sigma quantifier must be at least 1")
        if self._peek() != "of":
            raise ValueError("Sigma quantifier must use '<N> of <pattern>'")
        self._next()
        pattern = self._peek()
        if pattern is None:
            raise ValueError("Sigma quantifier is missing a selection pattern")
        self._next()
        if pattern == "them":
            matched = [self.sel.get(i, False) for i in self.ids]
        else:
            ids = [i for i in self.ids if fnmatch.fnmatch(i, pattern)]
            matched = [self.sel.get(i, False) for i in ids]
        return (bool(matched) and all(matched)) if quant == "all" else \
            sum(matched) >= quant

    def _resolve_ids(self, name: str) -> bool:
        if "*" in name or "?" in name:
            ids = [i for i in self.ids if fnmatch.fnmatch(i, name)]
            return any(self.sel.get(i, False) for i in ids)
        if name not in self.sel:
            raise ValueError(f"Unknown selection in Sigma condition: {name}")
        return self.sel[name]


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


def _validate_rule(rule: SigmaRule) -> None:
    for selection_id in rule.selection_ids:
        _validate_selection(rule.detection[selection_id])
    _CondParser(
        _tokenize(rule.condition),
        {selection_id: False for selection_id in rule.selection_ids},
        rule.selection_ids,
    ).parse()
