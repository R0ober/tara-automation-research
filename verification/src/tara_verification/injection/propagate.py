"""Propagation: recompute the structured values that follow from an edit.

An S or L operator with policy "propagated" (C7, the score-benign cases)
changes a source value, for example a factor label, and every value computed
from it must change with it, or the case would also carry an M-tier
inconsistency. propagate() applies the source changes and recomputes, in
this order:

1. Each scored step: factor scores from their labels, total, feasibility.
2. Each inner node, bottom-up: the aggregated score and feasibility. OR
   takes the lowest scored child (null if none is scored); AND takes the
   node's own total, and without one keeps its stated aggregate.
3. The critical attack path, when the tree decides it (OR gates only).
4. The overall impact: the highest of the four ratings.
5. risk_determination: score, feasibility and impact copied from the tree
   and the damage scenario, risk value from the matrix, risk level.
6. The summary row: inherent impact, feasibility and risk, in the format
   the row already uses.

Sources are factor labels and impact ratings. Only structured fields change. Prose (scoring_basis, justifications, the
rationale of risk_determination) keeps its old wording: that a rationale no
longer fits its numbers is the L-tier defect itself. A null risk value is an
open assessment and stays null. Residual values are a treatment decision and
are not recomputed.

This module must not call validate.py: the validator checks its result.

PropagationError means the site cannot be propagated (a label not in its
table, a score outside every band, a missing matrix entry, a source on a
computed field, or a baseline that is not consistent); the operator skips it.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from .operators.base import band_of, lookup_risk, lowest_paths, risk_max, stated_score
from .pointer import Pointer, get_at, set_at

SCENARIOS = "threat_scenarios_and_attack_trees"
SUMMARY = "traceability_and_risk_summary"
OVERALL = "overall_impact_rating"
_WITH_SCORE = re.compile(r"^(?P<band>[^()]+?) \(Min Attack Potential = -?\d+\)$")


class PropagationError(ValueError):
    pass


def _int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


class _Doc:
    """A working copy that records which pointers it wrote."""

    def __init__(self, tara: dict):
        self.data = copy.deepcopy(tara)
        self.written: dict[Pointer, None] = {}

    def put(self, ptr: Pointer, value: Any) -> None:
        """Write a field that exists; a missing field is not added."""
        parent = get_at(self.data, ptr[:-1])
        if ptr[-1] in parent and parent[ptr[-1]] != value:
            parent[ptr[-1]] = value
            self.written[ptr] = None


_ABSENT = object()


def propagate(tara: dict, changes: list[tuple[Pointer, Any]]) -> list[tuple[Pointer, Any]]:
    """The source changes plus every structured value they change, as
    (pointer, new value) relative to tara. A list of unchanged length is
    reported element by element, like the validator's changed pointers.

    Raises PropagationError if tara itself is not consistent (propagation
    would also "fix" other scenarios), if a source is a computed field, or
    if a recomputed value is undefined."""
    if _recompute(_Doc(tara)).written:
        raise PropagationError("the baseline is not consistent")
    doc = _Doc(tara)
    for ptr, value in changes:
        set_at(doc.data, ptr, copy.deepcopy(value))
    recomputed = _recompute(doc)
    clash = [p for p, _ in changes if p in recomputed.written]
    if clash:
        raise PropagationError(f"source changes on computed fields: {clash}")
    out: list[tuple[Pointer, Any]] = []
    for ptr in [*(p for p, _ in changes), *recomputed.written]:
        _diff(_get(tara, ptr), get_at(doc.data, ptr), ptr, out)
    return out


def _recompute(doc: _Doc) -> _Doc:
    meth = doc.data["tara_metadata"]["methodology"]
    factors = meth["attack_potential_parameters"]
    mapping = meth["feasibility_mapping"]
    matrix = meth["risk_matrix"]
    levels = list(meth["impact_levels"])
    top = risk_max(matrix)
    for i, s in enumerate(doc.data[SCENARIOS]):
        base = (SCENARIOS, i)
        _tree(doc, (*base, "attack_tree"), s["attack_tree"], factors, mapping)
        _critical_path(doc, (*base, "attack_tree"), s["attack_tree"])
        _impact(doc, (*base, "associated_damage_scenario", "impact_ratings"),
                s["associated_damage_scenario"].get("impact_ratings") or {}, levels)
        _risk(doc, base, s, matrix, top)
    _summary(doc)
    return doc


def _get(doc: Any, ptr: Pointer) -> Any:
    try:
        return get_at(doc, ptr)
    except (KeyError, IndexError, TypeError):
        return _ABSENT


def _diff(old: Any, new: Any, ptr: Pointer, out: list) -> None:
    if isinstance(old, dict) and isinstance(new, dict) and list(old) == list(new):
        for k in old:
            _diff(old[k], new[k], (*ptr, k), out)
    elif isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
        for i, (o, n) in enumerate(zip(old, new)):
            _diff(o, n, (*ptr, i), out)
    elif old != new or type(old) is not type(new):
        out.append((ptr, copy.deepcopy(new)))


def _tree(doc: _Doc, ptr: Pointer, node: dict, factors: dict, mapping: dict) -> None:
    """Steps 1 and 2, post-order, so a parent sees its children's new scores."""
    for j, child in enumerate(node.get("children") or []):
        _tree(doc, (*ptr, "children", j), child, factors, mapping)
    ap = node.get("attack_potential")
    if isinstance(ap, dict):
        _score(doc, (*ptr, "attack_potential"), ap, factors, mapping)
    if node.get("children"):
        _aggregate(doc, ptr, node, mapping)


def _score(doc: _Doc, ptr: Pointer, ap: dict, factors: dict, mapping: dict) -> None:
    scores = []
    for f, table in factors.items():
        entry = ap.get(f)
        if isinstance(entry, dict):
            if entry.get("label") not in table:
                raise PropagationError(f"label {entry.get('label')!r} is not a {f} label")
            doc.put((*ptr, f, "score"), table[entry["label"]])
        scores.append(entry.get("score") if isinstance(entry, dict) else None)
    if not scores or not all(_int(x) for x in scores):
        return
    total = sum(scores)
    doc.put((*ptr, "total_score"), total)
    doc.put((*ptr, "feasibility_rating"), _band(total, mapping))


def _aggregate(doc: _Doc, ptr: Pointer, node: dict, mapping: dict) -> None:
    gate = node.get("gate")
    if gate == "OR":
        scored = [x for x in (stated_score(c) for c in node["children"]) if x is not None]
        if not all(_int(x) for x in scored):
            return
        agg = min(scored) if scored else None
    elif gate == "AND" and isinstance(node.get("attack_potential"), dict):
        agg = node["attack_potential"].get("total_score")
    else:
        return
    doc.put((*ptr, "aggregated_attack_potential_score"), agg)
    doc.put((*ptr, "aggregated_attack_feasibility"), _band(agg, mapping))


def _band(score: Any, mapping: dict) -> str | None:
    band = band_of(score, mapping)
    if score is not None and band is None:
        raise PropagationError(f"score {score} is in no feasibility band")
    return band


def _critical_path(doc: _Doc, ptr: Pointer, tree: dict) -> None:
    """Keep the stated path while it is still a lowest path; otherwise take
    the first lowest path in tree order. Undecidable trees are left alone."""
    if tree.get("critical_attack_path") is None or not tree.get("children"):
        return
    lowest = lowest_paths(tree)
    if lowest is None:
        return
    path = tree["critical_attack_path"]
    if not lowest:
        doc.put((*ptr, "critical_attack_path"), [])
    elif path not in lowest:
        doc.put((*ptr, "critical_attack_path"), list(lowest[0]))


def _impact(doc: _Doc, ptr: Pointer, ratings: dict, levels: list[str]) -> None:
    four = [v.get("rating") for k, v in ratings.items() if k != OVERALL and isinstance(v, dict)]
    if four and all(r in levels for r in four) and OVERALL in ratings:
        doc.put((*ptr, OVERALL), max(four, key=levels.index))


def _risk(doc: _Doc, base: Pointer, s: dict, matrix: dict, top: int) -> None:
    rd_ptr = (*base, "risk_determination")
    rd = s["risk_determination"]
    tree = s["attack_tree"]
    doc.put((*rd_ptr, "minimum_attack_potential_score"),
            tree.get("aggregated_attack_potential_score"))
    doc.put((*rd_ptr, "aggregated_attack_feasibility"), tree.get("aggregated_attack_feasibility"))
    overall = (s["associated_damage_scenario"].get("impact_ratings") or {}).get(OVERALL)
    doc.put((*rd_ptr, OVERALL), overall)
    if rd.get("inherent_risk_value") is None:
        return  # an open assessment stays open
    value = lookup_risk(matrix, overall, rd.get("aggregated_attack_feasibility"))
    if value is None:
        raise PropagationError(f"no matrix entry for {overall} and "
                               f"{rd.get('aggregated_attack_feasibility')}")
    doc.put((*rd_ptr, "inherent_risk_value"), value)
    doc.put((*rd_ptr, "inherent_risk_level"), f"{value} / {top}")


def _summary(doc: _Doc) -> None:
    by_id = {s["threat_scenario_id"]: s for s in doc.data[SCENARIOS]}
    for j, row in enumerate(doc.data.get(SUMMARY) or []):
        s = by_id.get(row.get("threat_scenario_id"))
        if s is None:
            continue
        rd = s["risk_determination"]
        ptr = (SUMMARY, j)
        doc.put((*ptr, "inherent_impact"), rd.get(OVERALL))
        doc.put((*ptr, "inherent_risk"), rd.get("inherent_risk_level"))
        band, score = rd.get("aggregated_attack_feasibility"), rd.get("minimum_attack_potential_score")
        old = row.get("inherent_feasibility")
        if band is None:
            text = None
        elif isinstance(old, str) and _WITH_SCORE.match(old) and score is not None:
            text = f"{band} (Min Attack Potential = {score})"
        else:
            text = band
        doc.put((*ptr, "inherent_feasibility"), text)
