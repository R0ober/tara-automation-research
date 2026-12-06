"""Check whether the evidence of a finding can be found in the documents.

Only string and JSON lookups; no TARA rule logic. The result is recorded next
to the finding and never changes or drops it. It feeds the "unsupported
findings" metric, which is unrelated to the category "unsupported".

Lookup (ADR 0001):
- "tara" and "item_definition": object_id names a top-level key (for example
  "tara_metadata" or "item_definition") or an object whose own ID (its first
  key ending in "_id") equals object_id. field is a dotted path inside it,
  without list indices; a list on the path is searched element by element.
  In the TARA, a field "traceability_and_risk_summary.<x>" with a scenario ID
  as object_id resolves <x> in that scenario's summary row.
- "functional_specification" has no structure: the quote must occur in the
  full text; object_id and field are ignored.
- relation "quote": the quote matches the resolved value, after collapsing
  whitespace on both sides:
  - A number, boolean or null matches only its whole JSON text, so "1" does
    not match 15.
  - A string matches when the quote is the whole value. A part of a string
    matches only in prose (a value of at least PROSE_WORDS words) and only on
    token boundaries, so "Low" does not match "Very Low" and "AT-1" does not
    match "AT-1-B1".
  If the field names an object or a list, the quote may match any key or leaf
  value below it under the same rules, or, for a quote of at least
  PROSE_WORDS words, all leaves joined; such a match is recorded with
  coarser_path true, because the cited field is less precise than the quote.
- functional_specification: the quote must occur on token boundaries.
- relation "absent": the quote (an ID) does not occur as a whole token
  anywhere in the document.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from ..contract import Evidence, Finding, to_dict

SUMMARY_KEY = "traceability_and_risk_summary"


@dataclass(frozen=True)
class Documents:
    tara_text: str
    item_text: str
    spec_text: str
    tara: Any
    item: Any

    @classmethod
    def from_texts(cls, tara_text: str, item_text: str, spec_text: str) -> Documents:
        return cls(tara_text, item_text, spec_text, _load(tara_text), _load(item_text))

    def text(self, document: str) -> str:
        return {"tara": self.tara_text, "item_definition": self.item_text,
                "functional_specification": self.spec_text}[document]

    def json(self, document: str) -> Any:
        return {"tara": self.tara, "item_definition": self.item}[document]


def _load(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


PROSE_WORDS = 4


def normalize(text: str) -> str:
    return " ".join(text.split())


def occurs(quote: str, text: str) -> bool:
    """quote occurs in text, not as part of a longer token or ID."""
    return id_occurs(quote, text)


def leaf_matches(quote: str, value: Any) -> bool:
    """quote (normalized) matches one leaf value; see the module docstring."""
    if not isinstance(value, str):
        return quote == json.dumps(value)
    text = normalize(value)
    if quote == text:
        return True
    return len(text.split()) >= PROSE_WORDS and occurs(quote, text)


def resolve_finding(finding: Finding, docs: Documents) -> dict:
    results = [resolve_evidence(e, docs) for e in finding.evidence]
    return {"location": to_dict(finding.location), "evidence": results,
            "all_resolved": all(r["resolved"] for r in results),
            "none_resolved": not any(r["resolved"] for r in results)}


COARSER = "coarser path"


def resolve_evidence(e: Evidence, docs: Documents) -> dict:
    """Resolution of one evidence item. coarser_path is true when the quote was
    found below the cited field (the field is an object or a list), not at it."""
    resolved, reason = _resolve(e, docs)
    return {**to_dict(e), "resolved": resolved, "reason": reason,
            "coarser_path": resolved and COARSER in reason}


def _resolve(e: Evidence, docs: Documents) -> tuple[bool, str]:
    if e.document not in ("tara", "item_definition", "functional_specification"):
        return False, f"unknown document {e.document!r}"
    if not e.quote or not e.quote.strip():
        return False, "empty quote"
    if e.relation == "absent":
        if id_occurs(e.quote.strip(), docs.text(e.document)):
            return False, f"{e.quote!r} occurs in {e.document}"
        return True, f"{e.quote!r} does not occur in {e.document}"
    if e.relation != "quote":
        return False, f"unknown relation {e.relation!r}"
    quote = normalize(e.quote)
    if e.document == "functional_specification":
        if occurs(quote, normalize(docs.spec_text)):
            return True, "quote found in the functional specification"
        return False, "quote not found in the functional specification"
    doc = docs.json(e.document)
    if doc is None:
        return False, f"{e.document} is not valid JSON"
    if not e.object_id or not e.field:
        return False, "quote evidence needs object_id and field"
    values = field_values(doc, e.object_id, e.field, tara=e.document == "tara")
    if values is None:
        return False, f"object {e.object_id!r} not found in {e.document}"
    if not values:
        return False, f"field {e.field!r} not found in {e.object_id!r}"
    for v in values:
        if not isinstance(v, (dict, list)) and leaf_matches(quote, v):
            return True, "quote found in the field"
    for v in values:
        if isinstance(v, (dict, list)) and _matches_below(quote, v):
            return True, (f"quote found in a key or leaf value under {e.field!r} "
                          f"(verified on a {COARSER})")
    partial = [v for v in values if _partial(quote, v)]
    if partial:
        if all(_is_prose(v) for v in partial):
            return False, "quote is in the field, but not on token boundaries"
        return False, ("quote is only part of a short value or a number; quote the "
                       "whole value")
    return False, "quote not found in the field value"


def id_occurs(identifier: str, text: str) -> bool:
    """True if identifier occurs as a whole token (not as part of a longer ID)."""
    pattern = rf"(?<![\w-]){re.escape(identifier)}(?![\w-]|\.\w)"
    return re.search(pattern, text) is not None


def find_objects(doc: Any, object_id: str) -> list[Any]:
    """Objects named object_id: a top-level key, or any object whose own ID
    (its first key ending in "_id") equals object_id."""
    found = []
    if isinstance(doc, dict) and object_id in doc:
        found.append(doc[object_id])

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            own = next((k for k in x if k.endswith("_id")), None)
            if own is not None and x[own] == object_id:
                found.append(x)
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(doc)
    return found


def field_values(doc: Any, object_id: str, field: str, *, tara: bool) -> list[Any] | None:
    """Values at field inside the object(s) named object_id. None if no object
    has that ID; an empty list if the field is missing."""
    if tara and field.startswith(SUMMARY_KEY + ".") and isinstance(doc, dict):
        rows = [r for r in doc.get(SUMMARY_KEY) or []
                if isinstance(r, dict) and r.get("threat_scenario_id") == object_id]
        if rows:
            rest = field[len(SUMMARY_KEY) + 1:]
            return [v for r in rows for v in _walk_path(r, rest.split("."))]
    objects = find_objects(doc, object_id)
    if not objects:
        return None
    return [v for o in objects for v in _walk_path(o, field.split("."))]


def _walk_path(node: Any, parts: list[str]) -> list[Any]:
    if not parts:
        return [node]
    if isinstance(node, list):
        return [v for item in node for v in _walk_path(item, parts)]
    if not isinstance(node, dict):
        return []
    # Longest key first, so that a key containing a dot still resolves.
    for n in range(len(parts), 0, -1):
        key = ".".join(parts[:n])
        if key in node:
            return _walk_path(node[key], parts[n:])
    return []


def _leaves_and_keys(value: Any) -> tuple[list[Any], list[str]]:
    """Leaf values and object keys below a list or object, in document order."""
    leaves: list[Any] = []
    keys: list[str] = []
    stack = [value]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            keys.extend(str(k) for k in x)
            stack.extend(reversed(list(x.values())))
        elif isinstance(x, list):
            stack.extend(reversed(x))
        else:
            leaves.append(x)
    return leaves, keys


def _matches_below(quote: str, value: Any) -> bool:
    """quote matches a leaf or a key below value, or, as prose, the leaves joined."""
    leaves, keys = _leaves_and_keys(value)
    if any(leaf_matches(quote, v) for v in leaves) or quote in (normalize(k) for k in keys):
        return True
    if len(quote.split()) < PROSE_WORDS:
        return False
    joined = normalize(" ".join(v if isinstance(v, str) else json.dumps(v) for v in leaves))
    return occurs(quote, joined)


def _is_prose(value: Any) -> bool:
    return isinstance(value, str) and len(normalize(value).split()) >= PROSE_WORDS


def _partial(quote: str, value: Any) -> bool:
    """quote is a plain substring of a leaf that leaf_matches rejected."""
    leaves = _leaves_and_keys(value)[0] if isinstance(value, (dict, list)) else [value]
    return any(quote in normalize(v if isinstance(v, str) else json.dumps(v))
               for v in leaves)
