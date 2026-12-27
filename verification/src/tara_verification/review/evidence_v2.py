"""Evidence paths with list indices (version 2 of the lookup in evidence.py).

evidence.py follows field paths without list indices (ADR 0001), so a path
such as "diagnostic_services[0].security_access_required" is not found even
when the quote is correct. This module checks such a path exactly and then
rewrites it without the index. evidence.py itself does not change.

Rules:
- An index is written "name[0]" or "name.0". A dictionary key made of digits
  wins over an index written with a dot.
- An index selects exactly that element. A path whose index is out of range,
  stands on something that is not a list, or selects an element without the
  quote keeps its original form and stays unresolved.
- A list on the path without an index is searched element by element, as in
  evidence.py.
- If the quote matches at the exact path, the path is rewritten without its
  indices. evidence.py searches every element, so it resolves the new path.
- Everything else (no index, relation "absent", the functional specification)
  is left to evidence.py unchanged.
"""

from __future__ import annotations

import re
from typing import Any

from ..contract import Evidence
from .evidence import (SUMMARY_KEY, Documents, _matches_below, find_objects, leaf_matches,
                       normalize, resolve_evidence)

LOOKUP_VERSION = "2"
_PART_RE = re.compile(r"([^\[\]]*)((?:\[\d+\])*)")


def parse_path(field: str) -> list[str | int] | None:
    """"a[0].b.1" -> ["a", 0, "b", "1"]. A bracketed index is an int; digits
    after a dot stay a string, because they may be a key. None if malformed."""
    out: list[str | int] = []
    for part in field.split("."):
        m = _PART_RE.fullmatch(part)
        if not part or not m:
            return None
        if m.group(1):
            out.append(m.group(1))
        out += [int(i) for i in re.findall(r"\d+", m.group(2))]
    return out


def has_index(field: Any) -> bool:
    path = parse_path(field) if isinstance(field, str) else None
    return bool(path) and any(isinstance(p, int) or p.isdigit() for p in path)


def _walk(node: Any, path: list[str | int], seen: tuple[str, ...] = ()):
    """(value, path without the indices used) for every match of path."""
    if not path:
        yield node, seen
        return
    head = path[0]
    if isinstance(node, list):
        if isinstance(head, int) or head.isdigit():
            if int(head) < len(node):
                yield from _walk(node[int(head)], path[1:], seen)
        else:
            for item in node:
                yield from _walk(item, path, seen)
    elif isinstance(node, dict):
        # Longest key first, so that a key containing a dot still resolves.
        for n in range(len(path), 0, -1):
            parts = path[:n]
            if all(isinstance(p, str) for p in parts) and ".".join(parts) in node:
                key = ".".join(parts)
                yield from _walk(node[key], path[n:], (*seen, key))
                return


def _candidates(e: Evidence, path: list[str | int], docs: Documents):
    doc = docs.json(e.document)
    if e.document == "tara" and path[0] == SUMMARY_KEY and isinstance(doc, dict):
        rows = doc.get(SUMMARY_KEY)
        rows = rows if isinstance(rows, list) else []
        rest = path[1:]
        if rest and (isinstance(rest[0], int) or rest[0].isdigit()):
            i, rest = int(rest[0]), rest[1:]
            rows = rows[i:i + 1]
        for row in rows:
            if isinstance(row, dict) and row.get("threat_scenario_id") == e.object_id:
                yield from _walk(row, rest, (SUMMARY_KEY,))
        return
    for obj in find_objects(doc, e.object_id):
        yield from _walk(obj, path)


def canonical_evidence(item: dict, docs: Documents) -> tuple[dict, dict]:
    """(evidence item, record). The item has its indices removed if the quote is
    at the exact path; otherwise it is returned unchanged. The record holds the
    original field and the result of both lookups."""
    e = Evidence.from_dict(item)
    v1 = resolve_evidence(e, docs)["resolved"]
    record = {"field": e.field, "canonical_field": e.field, "resolved_v1": v1,
              "resolved_v2": v1}
    if (v1 or e.relation != "quote" or e.document not in ("tara", "item_definition")
            or not e.object_id or not e.quote or not has_index(e.field)):
        return item, record
    quote = normalize(e.quote)
    for value, parts in _candidates(e, parse_path(e.field), docs):
        below = isinstance(value, (dict, list))
        if not (_matches_below(quote, value) if below else leaf_matches(quote, value)):
            continue
        new = {**item, "field": ".".join(parts)}
        if resolve_evidence(Evidence.from_dict(new), docs)["resolved"]:
            return new, {**record, "canonical_field": new["field"], "resolved_v2": True}
    return item, record


def canonical_finding(finding: dict, docs: Documents) -> tuple[dict, list[dict]]:
    """The finding with canonical evidence paths, and one record per item."""
    pairs = [canonical_evidence(e, docs) for e in finding["evidence"]]
    return {**finding, "evidence": [e for e, _ in pairs]}, [r for _, r in pairs]
