"""Checks for the flat attack trees of the generation pipeline.

A generated TARA stores all attack steps of a tree in one list, "children",
and all gates, with the root gate, in another, "gate_nodes". Each node names
its parent in "parent_node_id". The steps have a feasibility rating and no
scores, so the checks compare ratings:

- The tree has one root gate. Every other node has a parent that is a gate of
  the same tree, and the parents form no cycle.
- The rating of a gate follows from its children. The rule for AND and OR,
  min or max, comes from tree_aggregation_rules of the TARA under review. A
  rule in other words is not applied. The root gate follows the OR rule.
- The attack tree repeats the rating of its root gate.

A null rating means "not assessed". The gate above it is then reported only if
its rating is wrong whatever the missing rating is. A rating or gate type that
is not in the vocabulary is reported itself.

The checks for nested trees (scoring, summary) skip flat trees.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from ...contract import Evidence, Finding
from .case import Case
from .finding import finding, quote
from .shapes import as_dict, as_id, as_list, is_flat_tree, node_location, scenarios

# From the hardest to the easiest attack.
RATINGS = ("very low", "low", "medium", "high")
ROOT = "ROOT"
RULE_KEYS = {"AND_GATE": "AND_gate", "OR_GATE": "OR_gate", ROOT: "OR_gate"}
GATE_RATING = "aggregated_feasibility"
STEP_RATING = "attack_potential.feasibility_rating"
TREE_RATING = "aggregated_attack_feasibility"

_RULE = re.compile(r"\b(min|max)\b", re.IGNORECASE)


def check_flat_structure(case: Case) -> Iterator[Finding]:
    """C2: node IDs are unique, and every node hangs below the root gate."""
    for ts, tree in _flat_trees(case.tara):
        broken = _broken(tree)
        if broken:  # one finding for the tree, not one per node
            obj, field = node_location(ts, tree, "attack_tree", "gate_nodes")
            key = "node_id" if as_id(tree.get("node_id")) else None
            yield finding("contradiction", ts, obj, field,
                          f"The attack tree of {ts} {broken}, so its rating has no support.",
                          [quote("tara", obj, key, obj) if key else
                           quote("tara", ts, "threat_scenario_id", ts)])
            continue
        gates = _gates(tree)
        root = next((i for i, g in gates.items() if _is_root(g)), None)
        parents = {i: g.get("parent_node_id") for i, g in gates.items()}
        seen: set[str] = set()
        for node, path in _nodes(tree):
            nid, parent = as_id(node.get("node_id")), node.get("parent_node_id")
            if nid in seen:
                yield finding(
                    "contradiction", ts, nid, "node_id",
                    f"More than one node of the attack tree of {ts} has the ID {nid}.",
                    [quote("tara", nid, "node_id", nid)])
            if nid:
                seen.add(nid)
            obj, field = node_location(ts, node, path, "parent_node_id")
            name = nid or "A node without an ID"
            if parent is None:
                if _is_root(node) and nid != root:
                    yield finding(
                        "contradiction", ts, obj, field,
                        f"{name} is a second root gate of the attack tree of {ts}, besides "
                        f"{root}.",
                        _parent_evidence(ts, node, path))
                elif not _is_root(node):
                    yield finding(
                        "contradiction", ts, obj, field,
                        f"{name} has no parent, so it is not part of the attack tree of {ts}.",
                        _parent_evidence(ts, node, path))
            elif not isinstance(parent, str) or parent not in gates:
                yield finding(
                    "contradiction", ts, obj, field,
                    f"The parent of {name} is {_show(parent)}, which is not a gate of the "
                    f"attack tree of {ts}.",
                    _parent_evidence(ts, node, path))
            elif nid in gates and _in_cycle(nid, parents):
                yield finding(
                    "contradiction", ts, obj, field,
                    f"The parents of {name} form a cycle, so it does not reach the root gate.",
                    [quote("tara", obj, field, parent)])


def check_flat_aggregation(case: Case) -> Iterator[Finding]:
    """C4: the rating of each gate, and of the tree, follows the stated rule."""
    methodology = as_dict(as_dict(case.tara.get("tara_metadata")).get("methodology"))
    rules = as_dict(methodology.get("tree_aggregation_rules"))
    for ts, tree in _flat_trees(case.tara):
        yield from _vocabulary(ts, tree)
        if _broken(tree):
            continue
        children: dict[str, list[tuple[dict, str]]] = {}
        ids: list[str] = []
        for node, path in _nodes(tree):
            ids.append(as_id(node.get("node_id")) or "")
            parent = as_id(node.get("parent_node_id"))
            if parent:
                children.setdefault(parent, []).append((node, path))
        for gid, gate in _gates(tree).items():
            if ids.count(gid) == 1:  # check_flat_structure reports a repeated ID
                yield from _gate_finding(ts, gid, gate, children.get(gid, []), rules)
        yield from _tree_rating(ts, tree)


CHECKS = [check_flat_structure, check_flat_aggregation]


# Helpers


def _is_root(node: dict) -> bool:
    return node.get("node_type") == ROOT and node.get("parent_node_id") is None


def _broken(tree: dict) -> str | None:
    """Why the nodes of a flat tree cannot be connected at all, or None.

    The pipeline writes an empty tree without a rating for a scenario that it
    did not assess. That is no error."""
    if not any(True for _ in _nodes(tree)):
        return None if tree.get(TREE_RATING) is None else "has a rating but no nodes"
    if not any(_is_root(g) for g in _gates(tree).values()):
        return "has no root gate"
    steps = [c for c in as_list(tree.get("children")) if isinstance(c, dict)]
    if steps and not any("parent_node_id" in c for c in steps):
        return "has no attack step with a parent_node_id"
    return None


def _vocabulary(ts: str, tree: dict) -> Iterator[Finding]:
    """Every stated rating, and the type of every gate, is a known one."""
    stated = [(TREE_RATING, tree.get(TREE_RATING), tree, "attack_tree")]
    for node, path in _nodes(tree):
        value, _, _ = _rating(ts, node, path)
        stated.append((GATE_RATING if path.endswith("gate_nodes") else STEP_RATING,
                       value, node, path))
        node_type = node.get("node_type")
        if path.endswith("gate_nodes") and \
                not (isinstance(node_type, str) and node_type in RULE_KEYS):
            obj, field = node_location(ts, node, path, "node_type")
            yield finding(
                "contradiction", ts, obj, field,
                f"{_show(node_type)} is not a gate type ({', '.join(RULE_KEYS)}).",
                _value_evidence(ts, node, path, "node_type", node_type))
    for key, value, node, path in stated:
        if value is not None and _level(value) is None:
            obj, field = node_location(ts, node, path, key)
            yield finding(
                "contradiction", ts, obj, field,
                f"{_show(value)} is not a feasibility rating (Very Low, Low, Medium, High).",
                _value_evidence(ts, node, path, key, value))


def _gate_finding(ts: str, gid: str, gate: dict, children: list[tuple[dict, str]],
                  rules: dict) -> Iterator[Finding]:
    stated = gate.get(GATE_RATING)
    if _level(stated) is None:
        return  # not assessed, or reported by _vocabulary
    if not children:
        yield finding(
            "contradiction", ts, gid, GATE_RATING,
            f"{gid} has no child, so nothing supports its rating {_show(stated)}.",
            [quote("tara", gid, GATE_RATING, stated)])
        return
    node_type = gate.get("node_type")
    key = RULE_KEYS.get(node_type) if isinstance(node_type, str) else None
    rule = _rule(rules.get(key)) if key else None
    level = _level(stated)
    if rule is None:
        return
    rated = [(lv, *_rating(ts, n, p)) for n, p in children
             if (lv := _level(_rating(ts, n, p)[0])) is not None]
    if not rated:
        return
    pick = min if rule == "min" else max
    expected = pick(rated, key=lambda r: r[0])
    if len(rated) == len(children):
        wrong = level != expected[0]
    else:  # a missing rating can only lower a min and raise a max
        wrong = level > expected[0] if rule == "min" else level < expected[0]
    if wrong:
        which = "lowest" if rule == "min" else "highest"
        yield finding(
            "contradiction", ts, gid, GATE_RATING,
            f"The {key} rule gives the {which} child rating, {expected[1]}, but the rating "
            f"of {gid} is {_show(stated)}.",
            [quote("tara", gid, GATE_RATING, stated),
             *(quote("tara", obj, field, value) for _, value, obj, field in rated),
             quote("tara", "tara_metadata", f"methodology.tree_aggregation_rules.{key}",
                   rules[key])])


def _tree_rating(ts: str, tree: dict) -> Iterator[Finding]:
    """The tree repeats the rating of its root gate."""
    roots = [(i, g) for i, g in _gates(tree).items() if _is_root(g)]
    if len(roots) != 1:
        return  # check_flat_structure reports a second root
    gid, gate = roots[0]
    stated, source = tree.get(TREE_RATING), gate.get(GATE_RATING)
    if _level(stated) is None or (source is not None and _level(source) is None):
        return  # not assessed, or reported by _vocabulary
    if _level(stated) == _level(source):
        return
    obj, field = node_location(ts, tree, "attack_tree", TREE_RATING)
    yield finding(
        "contradiction", ts, obj, field,
        f"The feasibility of the attack tree is {_show(stated)}, but its root gate {gid} "
        f"has {_show(source)}.",
        [quote("tara", obj, field, stated), quote("tara", gid, GATE_RATING, source)])


def _flat_trees(tara: dict) -> Iterator[tuple[str, dict]]:
    for ts, s in scenarios(tara):
        tree = s.get("attack_tree")
        if is_flat_tree(tree):
            yield ts, tree


def _nodes(tree: dict) -> Iterator[tuple[dict, str]]:
    """(node, path) for every step and gate of a flat tree."""
    for key in ("children", "gate_nodes"):
        for node in as_list(tree.get(key)):
            if isinstance(node, dict):
                yield node, f"attack_tree.{key}"


def _gates(tree: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for gate in map(as_dict, as_list(tree.get("gate_nodes"))):
        gid = as_id(gate.get("node_id"))
        if gid:
            out.setdefault(gid, gate)
    return out


def _in_cycle(gid: str, parents: dict[str, object]) -> bool:
    """gid is its own ancestor. Nodes below a cycle are not reported."""
    at, seen = parents.get(gid), set()
    while isinstance(at, str) and at in parents and at not in seen:
        if at == gid:
            return True
        seen.add(at)
        at = parents[at]
    return False


def _parent_evidence(ts: str, node: dict, path: str) -> list[Evidence]:
    return _value_evidence(ts, node, path, "parent_node_id", node.get("parent_node_id"))


def _value_evidence(ts: str, node: dict, path: str, key: str, value: object) -> list[Evidence]:
    """The stated value, or the node itself when the field is missing or holds no
    single value to quote."""
    present = key.split(".")[0] in node
    blank = isinstance(value, str) and not value.strip()
    if present and not blank and not isinstance(value, (dict, list)):
        return [quote("tara", *node_location(ts, node, path, key), value)]
    key = next((k for k in ("node_id", "title", "node_type") if as_id(node.get(k))), None)
    return [quote("tara", *node_location(ts, node, path, key), node[key])] if key else \
        [quote("tara", ts, "threat_scenario_id", ts)]


def _rating(ts: str, node: dict, path: str) -> tuple[object, str, str]:
    """(rating, object_id, field) of a step or a gate."""
    if path.endswith("gate_nodes"):
        return node.get(GATE_RATING), *node_location(ts, node, path, GATE_RATING)
    value = as_dict(node.get("attack_potential")).get("feasibility_rating")
    return value, *node_location(ts, node, path, STEP_RATING)


def _rule(text: object) -> str | None:
    """"min" or "max" if the rule names exactly one of them."""
    found = {m.lower() for m in _RULE.findall(text)} if isinstance(text, str) else set()
    return found.pop() if len(found) == 1 else None


def _level(rating: object) -> int | None:
    name = " ".join(rating.lower().split()) if isinstance(rating, str) else None
    return RATINGS.index(name) if name in RATINGS else None


def _show(value: object) -> str:
    return value if isinstance(value, str) and value.strip() else json.dumps(value)
