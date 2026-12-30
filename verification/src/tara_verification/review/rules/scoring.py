"""Step 3: score, band, aggregation, impact and risk checks (C3, C4, C6).

Every table comes from tara_metadata.methodology of the TARA under review:
the factor tables (attack_potential_parameters), feasibility_mapping,
risk_matrix and impact_levels. Each check compares two adjacent values, so
one wrong value gives a small set of findings near it.

A null score, band, impact or risk means "not assessed" and is never
reported (B6, and unscored attack trees). Only OR gates are checked: the
methodology describes the AND rule only in words, and no nested tree has an AND
gate. flat_tree.py checks the gates of a flat tree, which has ratings only.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from ...contract import Evidence, Finding
from .case import Case
from .finding import finding, quote
from .shapes import (as_dict, as_id, as_list, is_flat_tree, is_int as _is_int,
                     node_location, nodes_with_path, same, scenarios)

DIMENSIONS = ("Safety", "Financial", "Operational", "Privacy")
OVERALL = "overall_impact_rating"
RD = "risk_determination"
IMPACT = "associated_damage_scenario.impact_ratings"
META = "tara_metadata"

_RANGE = re.compile(r"^\s*(\d+)\s*-\s*(\d+)\s*$")
_BOUND = re.compile(r"^\s*(>=|>|<=|<)\s*(\d+)\s*$")


class Methodology:
    """The tables of one TARA, with lookups that return None when a value is
    missing from a table."""

    def __init__(self, tara: dict):
        m = as_dict(as_dict(tara.get("tara_metadata")).get("methodology"))
        self.factors: dict = as_dict(m.get("attack_potential_parameters"))
        self.mapping: dict = as_dict(m.get("feasibility_mapping"))
        self.matrix: dict = as_dict(m.get("risk_matrix"))
        self.levels: list = [x for x in as_list(m.get("impact_levels")) if isinstance(x, str)]

    def band(self, score: object) -> str | None:
        entry = self.band_entry(score)
        return entry[1] if entry else None

    def band_entry(self, score: object) -> tuple[str, object] | None:
        """(key as written in feasibility_mapping, band) for a score, or None."""
        if not _is_int(score):
            return None
        for key, band in self.mapping.items():
            k = _norm_key(key)
            r, b = _RANGE.match(k), _BOUND.match(k)
            if (r and int(r[1]) <= score <= int(r[2])) or (b and _compare(score, b[1], int(b[2]))):
                return str(key), band
        return None

    def risk(self, impact: object, feasibility: object) -> int | None:
        row = self.matrix.get(impact) if isinstance(impact, str) else None
        value = row.get(feasibility) if isinstance(row, dict) and isinstance(feasibility, str) \
            else None
        return value if _is_int(value) else None

    def risk_max(self) -> int | None:
        values = [v for row in self.matrix.values() if isinstance(row, dict)
                  for v in row.values() if _is_int(v)]
        return max(values) if values else None


def check_node_scores(case: Case) -> Iterator[Finding]:
    """C3 and C4 at a scored node: factor scores, total and band."""
    m = Methodology(case.tara)
    for ts, node, path in _tree_nodes(case.tara):
        ap = node.get("attack_potential")
        if not isinstance(ap, dict):
            continue
        loc = _locator(ts, node, path)
        for factor, table in m.factors.items():
            entry = ap.get(factor)
            if not isinstance(entry, dict):
                continue
            label, score = entry.get("label"), entry.get("score")
            expected = table.get(label) if isinstance(table, dict) and isinstance(label, str) \
                else None
            if _is_int(score) and _is_int(expected) and score != expected:
                obj, field = loc(f"attack_potential.{factor}.score")
                yield finding(
                    "contradiction", ts, obj, field,
                    f"The {factor} label {label} has score {expected} in the methodology, "
                    f"but the stated score is {score}.",
                    [quote("tara", obj, field, score),
                     quote("tara", *loc(f"attack_potential.{factor}.label"), label),
                     _table(f"attack_potential_parameters.{factor}.{label}", expected)])
        # The total adds the node's own factor scores, whatever the factors are.
        factors = {k: e["score"] for k, e in ap.items() if isinstance(e, dict) and "score" in e}
        scores = list(factors.values())
        total = ap.get("total_score")
        if _is_int(total) and scores and all(_is_int(x) for x in scores) \
                and total != sum(scores):
            obj, field = loc("attack_potential.total_score")
            yield finding(
                "contradiction", ts, obj, field,
                f"The factor scores add up to {sum(scores)}, but the total score is {total}.",
                [quote("tara", obj, field, total),
                 *(quote("tara", *loc(f"attack_potential.{k}.score"), v)
                   for k, v in factors.items())])
        yield from _band_finding(m, ts, loc, total, "attack_potential.total_score",
                                 ap.get("feasibility_rating"),
                                 "attack_potential.feasibility_rating", "total score")


def check_aggregation(case: Case) -> Iterator[Finding]:
    """C4 at an OR node: the aggregate is the lowest child score, with its band."""
    m = Methodology(case.tara)
    for ts, node, path in _tree_nodes(case.tara):
        children = as_list(node.get("children"))
        if not children or node.get("gate") != "OR" or is_flat_tree(node):
            continue
        child_scores = [_node_score(c) for c in children]
        if any(x is not None and not _is_int(x) for x in child_scores):
            continue  # a child score that is not a number: the rule cannot be applied
        child_scores = [x for x in child_scores if _is_int(x)]
        loc = _locator(ts, node, path)
        name = as_id(node.get("node_id")) or "this node"
        stated = node.get("aggregated_attack_potential_score")
        band = node.get("aggregated_attack_feasibility")
        if child_scores:
            if _is_int(stated) and stated != min(child_scores):
                obj, field = loc("aggregated_attack_potential_score")
                yield finding(
                    "contradiction", ts, obj, field,
                    f"The OR rule gives the lowest child score, {min(child_scores)}, but the "
                    f"aggregated score is {stated}.",
                    [quote("tara", obj, field, stated), *_child_scores(ts, children, path)])
            yield from _band_finding(m, ts, loc, stated, "aggregated_attack_potential_score",
                                     band, "aggregated_attack_feasibility", "aggregated score")
            continue
        for key, value in (("aggregated_attack_potential_score", stated),
                           ("aggregated_attack_feasibility", band)):
            if value is not None:
                obj, field = loc(key)
                yield finding(
                    "contradiction", ts, obj, field,
                    f"No child of {name} is scored, so the OR rule leaves {key} null, but "
                    f"it is {_show(value)}.",
                    [quote("tara", obj, field, value)])


def check_risk_determination(case: Case) -> Iterator[Finding]:
    """C4: risk_determination copies the tree and the damage scenario, and the risk
    value and level follow the matrix."""
    m = Methodology(case.tara)
    for ts, s in scenarios(case.tara):
        rd = s.get(RD)
        if not isinstance(rd, dict):
            continue
        root = s.get("attack_tree")
        impacts = as_dict(s.get("associated_damage_scenario")).get("impact_ratings")
        root_at = (lambda name: node_location(ts, root, "attack_tree", name)) \
            if isinstance(root, dict) else None
        copies = (
            ("minimum_attack_potential_score", root, "aggregated_attack_potential_score",
             "the aggregated score of the attack tree", root_at),
            ("aggregated_attack_feasibility", root, "aggregated_attack_feasibility",
             "the aggregated feasibility of the attack tree", root_at),
            (OVERALL, impacts, OVERALL, "the overall impact of the damage scenario",
             lambda name: (ts, f"{IMPACT}.{name}")),
        )
        for key, parent, name, what, source_at in copies:
            value = rd.get(key)
            if value is None or not isinstance(parent, dict):
                continue  # nothing stated, or no source to compare with
            source = parent.get(name)
            if source is None:
                claim = f"{RD}.{key} is {_show(value)}, but {what} is null (not assessed)."
            elif not same(value, source):
                claim = f"{RD}.{key} is {_show(value)}, but {what} is {_show(source)}."
            else:
                continue
            yield finding(
                "contradiction", ts, ts, f"{RD}.{key}", claim,
                [quote("tara", ts, f"{RD}.{key}", value),
                 quote("tara", *source_at(name), source)])
        value = rd.get("inherent_risk_value")
        impact, feasibility = rd.get(OVERALL), rd.get("aggregated_attack_feasibility")
        expected = m.risk(impact, feasibility)
        if _is_int(value) and expected is not None and value != expected:
            yield finding(
                "contradiction", ts, ts, f"{RD}.inherent_risk_value",
                f"The risk matrix gives {expected} for impact {impact} and "
                f"feasibility {feasibility}, but the risk value is {value}.",
                [quote("tara", ts, f"{RD}.inherent_risk_value", value),
                 quote("tara", ts, f"{RD}.{OVERALL}", impact),
                 quote("tara", ts, f"{RD}.aggregated_attack_feasibility", feasibility),
                 _table(f"risk_matrix.{impact}.{feasibility}", expected)])
        level, top = rd.get("inherent_risk_level"), m.risk_max()
        if _is_int(value) and isinstance(level, str) and top is not None \
                and "".join(level.split()) != f"{value}/{top}":
            yield finding(
                "contradiction", ts, ts, f"{RD}.inherent_risk_level",
                f"The risk level should read {value} / {top} for risk value {value}, but it "
                f"is {level}.",
                [quote("tara", ts, f"{RD}.inherent_risk_level", level),
                 quote("tara", ts, f"{RD}.inherent_risk_value", value)])


def check_impacts(case: Case) -> Iterator[Finding]:
    """The overall impact is the highest of the four, and each impact matches the
    expected_sfop_impact of the damage scenario in the item definition (C6). With
    several linked damage scenarios, it matches the highest of their impacts."""
    m = Methodology(case.tara)
    expected_by_damage = _expected_impacts(case.item)
    for ts, s in scenarios(case.tara):
        damage = as_dict(s.get("associated_damage_scenario"))
        ratings = damage.get("impact_ratings")
        if not isinstance(ratings, dict):
            continue
        stated = {d: as_dict(ratings.get(d)).get("rating") for d in DIMENSIONS}
        wrong = _overall_claim(m, stated, ratings.get(OVERALL))
        if wrong:
            claim, dimension = wrong
            field = f"{IMPACT}.{OVERALL}"
            yield finding("contradiction", ts, ts, field, claim,
                          [quote("tara", ts, field, ratings.get(OVERALL)),
                           quote("tara", ts, f"{IMPACT}.{dimension}.rating",
                                 stated[dimension])])
        ids = _damage_ids(damage)
        for d in DIMENSIONS:
            damage_id, expected = _expected_impact(m, expected_by_damage, ids, d, stated[d])
            if stated[d] is not None and expected is not None \
                    and not same(stated[d], expected):
                field = f"{IMPACT}.{d}.rating"
                highest = f", the highest of {', '.join(ids)}" if len(ids) > 1 else ""
                yield finding(
                    "contradiction", ts, ts, field,
                    f"The item definition expects {d} impact {expected} for {damage_id}"
                    f"{highest}, but the TARA rates it {stated[d]}.",
                    [quote("tara", ts, field, stated[d]),
                     quote("item_definition", damage_id, f"expected_sfop_impact.{d}",
                           expected)])


CHECKS = [check_node_scores, check_aggregation, check_risk_determination, check_impacts]


# Helpers


def _band_finding(m: Methodology, ts: str, loc, score: object, score_key: str,
                  band: object, key: str, what: str) -> Iterator[Finding]:
    entry = m.band_entry(score)
    if band is None or entry is None or band == entry[1]:
        return
    table_key, expected = entry
    obj, field = loc(key)
    yield finding(
        "contradiction", ts, obj, field,
        f"The {what} {score} is in the {expected} band, but the stated feasibility is "
        f"{_show(band)}.",
        [quote("tara", obj, field, band), quote("tara", *loc(score_key), score),
         _table(f"feasibility_mapping.{table_key}", expected)])


def _table(field: str, value: object) -> Evidence:
    """Evidence from a methodology table, located as in the labels (ADR 0001)."""
    return quote("tara", META, f"methodology.{field}", value)


def _child_scores(ts: str, children: list, path: str) -> list[Evidence]:
    """Evidence for every integer child score of an OR node."""
    out = []
    for child in children:
        score = _node_score(child)
        if _is_int(score):
            key = ("attack_potential.total_score"
                   if isinstance(child.get("attack_potential"), dict)
                   else "aggregated_attack_potential_score")
            out.append(quote("tara", *node_location(ts, child, f"{path}.children", key), score))
    return out


def _overall_claim(m: Methodology, stated: dict,
                   overall: object) -> tuple[str, str] | None:
    """(claim, dimension with the highest rating) if the overall impact is not the
    highest rating, else None.

    With all four ratings known, the overall impact must equal the highest.
    With some ratings null, it must be at least the highest known one."""
    if not isinstance(overall, str) or overall not in m.levels:
        return None
    known = [r for r in stated.values() if isinstance(r, str) and r in m.levels]
    if not known:
        return None
    highest = max(known, key=m.levels.index)
    dimension = next(d for d, r in stated.items() if r == highest)
    if len(known) == len(stated):
        if highest != overall:
            return (f"The highest of the four impact ratings is {highest}, but the overall "
                    f"impact is {overall}."), dimension
        return None
    if m.levels.index(highest) > m.levels.index(overall):
        return (f"The {dimension} impact is {highest}, which is higher than the overall "
                f"impact {overall}."), dimension
    return None


def _locator(ts: str, node: dict, path: str):
    """field -> (object_id, field) for a field of this node (ADR 0001)."""
    return lambda field: node_location(ts, node, path, field)


def _show(value: object) -> str:
    return value if isinstance(value, str) and value.strip() else json.dumps(value)


def _expected_impacts(item: dict) -> dict:
    out = {}
    for a in as_list(item.get("assets")):
        for d in map(as_dict, as_list(as_dict(a).get("damage_scenarios"))):
            if as_id(d.get("damage_id")):
                out.setdefault(d["damage_id"], d.get("expected_sfop_impact"))
    return out


def _damage_ids(damage: dict) -> list[str]:
    """The linked damage scenarios of a scenario, or its only damage_id."""
    linked = [i for i in map(as_id, as_list(damage.get("linked_damage_ids"))) if i]
    return list(dict.fromkeys(linked)) or [i for i in [as_id(damage.get("damage_id"))] if i]


def _expected_impact(m: Methodology, expected_by_damage: dict, ids: list[str],
                     dimension: str, stated: object) -> tuple[str | None, object]:
    """(damage ID, impact) with the highest expected impact of the damage scenarios.

    If the impact of one of several is unknown, the highest known one is only a
    lower bound: (None, None) unless the stated impact is below it."""
    found = [(i, as_dict(expected_by_damage.get(i)).get(dimension)) for i in ids]
    if len(found) == 1:
        return found[0]
    known = [(i, v) for i, v in found if isinstance(v, str) and v in m.levels]
    if not known:
        return None, None
    top = max(known, key=lambda x: m.levels.index(x[1]))
    if len(known) < len(found) and not (
            isinstance(stated, str) and stated in m.levels
            and m.levels.index(stated) < m.levels.index(top[1])):
        return None, None
    return top


def _tree_nodes(tara: dict) -> Iterator[tuple[str, dict, str]]:
    """(scenario ID, node, path) for every attack-tree node."""
    for ts, s in scenarios(tara):
        for node, path in nodes_with_path(s.get("attack_tree")):
            yield ts, node, path


def _node_score(node: object) -> object:
    """The score a node passes to its parent: its own total, or its aggregate."""
    if not isinstance(node, dict):
        return None
    ap = node.get("attack_potential")
    if isinstance(ap, dict):
        return ap.get("total_score")
    return node.get("aggregated_attack_potential_score")


def _norm_key(key: object) -> str:
    """Write "10\u201313", "\u226525" and "25+" as "10-13", ">=25" and ">=25"."""
    k = str(key).replace("\u2013", "-").replace("\u2014", "-")
    k = k.replace("\u2265", ">=").replace("\u2264", "<=")
    plus = re.fullmatch(r"\s*(\d+)\s*\+\s*", k)
    return f">={plus[1]}" if plus else k


def _compare(x: int, op: str, n: int) -> bool:
    return {">=": x >= n, ">": x > n, "<=": x <= n, "<": x < n}[op]
