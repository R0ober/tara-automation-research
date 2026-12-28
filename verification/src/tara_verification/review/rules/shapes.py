"""Safe access to JSON values of unknown shape.

A reviewed TARA can come from a model and can have any shape. The checks read
it only through these helpers, so an unexpected type never crashes a check.
"""

from __future__ import annotations

from collections.abc import Iterator


def as_dict(x: object) -> dict:
    """x if it is an object, else an empty one."""
    return x if isinstance(x, dict) else {}


def as_list(x: object) -> list:
    """x if it is a list, else an empty one. A string is not a list."""
    return x if isinstance(x, list) else []


def as_id(x: object) -> str | None:
    """x if it is a non-empty string, else None."""
    return x if isinstance(x, str) and x else None


def scenarios(tara: dict) -> Iterator[tuple[str, dict]]:
    """(scenario ID, scenario) for every scenario that has a string ID.

    A scenario without an ID cannot be located (ADR 0001), so it is skipped.
    """
    for s in as_list(tara.get("threat_scenarios_and_attack_trees")):
        ts = as_id(as_dict(s).get("threat_scenario_id"))
        if ts:
            yield ts, s


def nodes(node: object) -> Iterator[dict]:
    """Every attack-tree node, depth first. Non-object entries are skipped."""
    for n, _ in nodes_with_path(node):
        yield n


def is_flat_tree(root: object) -> bool:
    """The tree lists its gates in gate_nodes, or its steps name their parent, as
    in the generation pipeline (see flat_tree.py). Other trees nest their nodes."""
    return isinstance(root, dict) and (
        isinstance(root.get("gate_nodes"), list)
        or any("parent_node_id" in as_dict(c) for c in as_list(root.get("children"))))


def is_int(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def nodes_with_path(root: object, path: str = "attack_tree") -> Iterator[tuple[dict, str]]:
    """(node, dotted path from the scenario without list indices), depth first.

    The path locates a node that has no node_id (ADR 0001: the field is the
    full path from the scenario object)."""
    if not isinstance(root, dict):
        return
    yield root, path
    for child in as_list(root.get("children")):
        yield from nodes_with_path(child, f"{path}.children")
    if is_flat_tree(root):
        for gate in as_list(root.get("gate_nodes")):
            yield from nodes_with_path(gate, f"{path}.gate_nodes")


def node_location(ts: str, node: dict, path: str, field: str) -> tuple[str, str]:
    """(object_id, field) of a node field: the node ID, or the scenario ID and the
    full path when the node has no ID."""
    nid = as_id(node.get("node_id"))
    return (nid, field) if nid else (ts, f"{path}.{field}")


def same(a: object, b: object) -> bool:
    """Equality that does not treat True as 1 or 1.0 as 1."""
    return type(a) is type(b) and a == b
