"""Step 2: reference checks (C1a, C1b, C2, I1).

A reference field must hold exactly one ID, the ID must be defined in the
item definition, and it must be of the kind that the field expects. A list
field must be a list. TARA-internal references must point into their own
scenario. A target interface must belong to the target component, and the
damage scenario, parent component and connections of a threat scenario must
belong to its asset.

The generation pipeline finds its own assets. Their IDs, such as
ITEM-1:asset:FUNC-01:1, are not in the item definition, so the reviewer checks
the item and the function that the ID names, and that a generated scenario ID
starts with the ID of its asset. A generated asset has no entry to compare the
damage scenario, parent component and connections with. A scenario may list
several damage scenarios in linked_damage_ids; damage_id must be one of them.

A null value means "not assessed" and is never reported (B7). An object
without its own ID is located at the nearest object that has one; a scenario
without an ID cannot be located and is skipped.

Not checked: tara_metadata.item_id. It belongs to no scenario, so a finding
on it has no valid location under ADR 0001.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from ...contract import Finding
from ..evidence import PROSE_WORDS
from .case import Case
from .finding import absent, finding, quote
from .item import ItemFacts, generated_asset, item_facts
from .shapes import as_dict, as_id, as_list, node_location, nodes, nodes_with_path, scenarios

SUMMARY = "traceability_and_risk_summary"

# One ID: upper-case segments joined by "-" or ".", with no spaces or other text.
ID_RE = re.compile(r"^[A-Z0-9]+(?:[-.][A-Z0-9]+)+$")
LINKED = "associated_damage_scenario.linked_damage_ids"
REQUIREMENTS = "proposed_risk_treatment.cybersecurity_requirements"

# Goal and requirement IDs inside the free text of treatment_decision.
TREATMENT_ID_RE = re.compile(r"\b(?:CG|CSR)-[A-Z0-9]+(?:[-.][A-Z0-9]+)*")


def check_references(case: Case) -> Iterator[Finding]:
    facts = item_facts(case.item)
    for ts, obj, field, kind, value, is_list in _reference_fields(case.tara):
        if is_list:
            yield from _check_list(facts, ts, obj, field, kind, value)
        else:
            yield from _check_reference(facts, ts, obj, field, kind, value)


def check_internal_references(case: Case) -> Iterator[Finding]:
    """C2: critical paths and treatment decisions point into their own scenario."""
    first: dict[str, dict] = {}
    for ts, s in scenarios(case.tara):
        first.setdefault(ts, s)
        root = as_dict(s.get("attack_tree"))
        obj, field = node_location(ts, root, "attack_tree", "critical_attack_path")
        path = root.get("critical_attack_path")
        if path is None:
            continue
        if not isinstance(path, list):
            yield _not_a_list(ts, obj, field, "node", path)
            continue
        own = {as_id(n.get("node_id")) for n in nodes(root)} - {None}
        for node_id in path:
            if not isinstance(node_id, str) or node_id not in own:
                shown = node_id if isinstance(node_id, str) else _json(node_id)
                yield finding(
                    "contradiction", ts, obj, field,
                    f"The critical attack path names {shown}, which is not a node of the "
                    f"attack tree of {ts}.",
                    [quote("tara", obj, field, shown)])
    for row in map(as_dict, as_list(case.tara.get(SUMMARY))):
        ts = as_id(row.get("threat_scenario_id"))
        text = row.get("treatment_decision")
        if ts not in first or not isinstance(text, str):
            continue
        treatment = as_dict(first[ts].get("proposed_risk_treatment"))
        own = {as_id(as_dict(g).get("goal_id"))
               for g in as_list(treatment.get("cybersecurity_goals"))}
        own |= {as_id(as_dict(r).get("requirement_id"))
                for r in as_list(treatment.get("cybersecurity_requirements"))}
        field = f"{SUMMARY}.treatment_decision"
        # ADR 0001: a short value is quoted whole, prose may be quoted in part.
        short = len(text.split()) < PROSE_WORDS
        for id_ in sorted(set(TREATMENT_ID_RE.findall(text)) - own):
            yield finding(
                "contradiction", ts, ts, field,
                f"The summary row of {ts} names {id_}, which is not a goal or requirement "
                f"of {ts}.",
                [quote("tara", ts, field, text if short else id_)])


def check_interface_endpoints(case: Case) -> Iterator[Finding]:
    """I1: the target interface of an attack step belongs to its target component."""
    facts = item_facts(case.item)
    for ts, s in scenarios(case.tara):
        for node, path in nodes_with_path(s.get("attack_tree")):
            comp, intf = node.get("target_component"), node.get("target_interface")
            if facts.kind(comp) != "component" or facts.kind(intf) != "interface":
                continue  # the reference checks report these
            endpoints = facts.interface_endpoints.get(intf, ())
            if comp not in endpoints and facts.instances.get(comp) not in endpoints:
                nid, field = node_location(ts, node, path, "target_interface")
                yield finding(
                    "infeasible", ts, nid, field,
                    f"{intf} connects {', '.join(endpoints) or 'no component'}, not {comp}, "
                    "so the attack step cannot use it on its target component.",
                    [quote("tara", nid, field, intf),
                     *(quote("item_definition", intf, "endpoints", e) for e in endpoints)])


def check_asset_damage(case: Case) -> Iterator[Finding]:
    """The damage scenario, parent component and connections match the asset."""
    facts = item_facts(case.item)
    for ts, s in scenarios(case.tara):
        target = as_dict(s.get("targeted_asset"))
        asset = target.get("asset_id")
        if facts.kind(asset) != "asset":
            continue
        damage = as_dict(s.get("associated_damage_scenario")).get("damage_id")
        own_damages = facts.asset_damages.get(asset, ())
        if facts.kind(damage) == "damage" and damage not in own_damages:
            field = "associated_damage_scenario.damage_id"
            yield finding(
                "contradiction", ts, ts, field,
                f"{damage} is not a damage scenario of {asset}.",
                [quote("tara", ts, field, damage),
                 *(quote("item_definition", asset, "damage_scenarios.damage_id", d)
                   for d in own_damages)])
        parent = target.get("parent_component")
        expected = facts.asset_parent.get(asset)
        if facts.kind(parent) == "component" and expected is not None and parent != expected:
            field = "targeted_asset.parent_component"
            yield finding(
                "contradiction", ts, ts, field,
                f"The parent component of {asset} is {expected}, not {parent}.",
                [quote("tara", ts, field, parent),
                 quote("item_definition", asset, "parent_component", expected)])
        own_connections = facts.asset_connections.get(asset, ())
        field = "targeted_asset.associated_connections"
        for conn in as_list(target.get("associated_connections")):
            if facts.kind(conn) == "connection" and conn not in own_connections:
                yield finding(
                    "contradiction", ts, ts, field,
                    f"{conn} is not an associated connection of {asset}.",
                    [quote("tara", ts, field, conn),
                     *(quote("item_definition", asset, "associated_connections", c)
                       for c in own_connections)])


def check_generated_scenario(case: Case) -> Iterator[Finding]:
    """C1: a generated scenario ID, <asset ID>:scenario:<n>, names the targeted asset."""
    for ts, s in scenarios(case.tara):
        named = ts.rpartition(":scenario:")[0]
        asset = as_dict(s.get("targeted_asset")).get("asset_id")
        if generated_asset(named) and isinstance(asset, str) and asset != named:
            field = "targeted_asset.asset_id"
            yield finding(
                "contradiction", ts, ts, field,
                f"The scenario ID names the asset {named}, but the targeted asset is {asset}.",
                [quote("tara", ts, field, asset), quote("tara", ts, "threat_scenario_id", ts)])


def check_linked_damages(case: Case) -> Iterator[Finding]:
    """C1: damage_id is one of the linked damage scenarios."""
    for ts, s in scenarios(case.tara):
        damage = as_dict(s.get("associated_damage_scenario"))
        did, linked = as_id(damage.get("damage_id")), damage.get("linked_damage_ids")
        if did and isinstance(linked, list) and did not in linked:
            field = "associated_damage_scenario.damage_id"
            yield finding(
                "contradiction", ts, ts, field,
                f"{did} is not one of the linked damage scenarios {_json(linked)}.",
                [quote("tara", ts, field, did),
                 *(quote("tara", ts, LINKED, d) for d in linked if as_id(d))])


CHECKS = [check_references, check_internal_references, check_interface_endpoints,
          check_asset_damage, check_generated_scenario, check_linked_damages]


# Helpers


def _check_reference(facts: ItemFacts, ts: str, object_id: str, field: str, kind: str,
                     value: object) -> Iterator[Finding]:
    if value is None:
        return
    generated = generated_asset(value) if kind == "asset" else None
    if generated:
        yield from _check_generated(facts, ts, object_id, field, value, *generated)
        return
    if not isinstance(value, str) or not ID_RE.match(value):
        yield finding(
            "contradiction", ts, object_id, field,
            f"{field} must hold exactly one {kind} ID, but it holds {_json(value)}.",
            [quote("tara", object_id, field, value)])
        return
    actual = facts.kind(value)
    if actual is None:
        yield finding(
            "contradiction", ts, object_id, field,
            f"{value} is not defined in the item definition.",
            [quote("tara", object_id, field, value), absent("item_definition", value)])
    elif actual != kind:
        yield finding(
            "contradiction", ts, object_id, field,
            f"{field} must hold {_a(kind)} ID, but {value} is {_a(actual)}.",
            [quote("tara", object_id, field, value),
             quote("item_definition", value, facts.id_key(value), value)])


def _check_generated(facts: ItemFacts, ts: str, object_id: str, field: str, value: str,
                     item_id: str, function: str) -> Iterator[Finding]:
    """A generated asset ID names this item and one of its functions."""
    if facts.item_id is not None and item_id != facts.item_id:
        yield finding(
            "contradiction", ts, object_id, field,
            f"{value} names the item {item_id}, but the item is {facts.item_id}.",
            [quote("tara", object_id, field, value),
             quote("item_definition", "item_definition", "item_id", facts.item_id)])
    if function not in facts.functions:
        yield finding(
            "contradiction", ts, object_id, field,
            f"{value} names the function {function}, which the item definition does not define.",
            [quote("tara", object_id, field, value), absent("item_definition", function)])


def _check_list(facts: ItemFacts, ts: str, object_id: str, field: str, kind: str,
                value: object) -> Iterator[Finding]:
    if value is None:
        return
    if not isinstance(value, list):
        yield _not_a_list(ts, object_id, field, kind, value)
        return
    for v in value:
        yield from _check_reference(facts, ts, object_id, field, kind, v)


def _not_a_list(ts: str, object_id: str, field: str, kind: str, value: object) -> Finding:
    return finding(
        "contradiction", ts, object_id, field,
        f"{field} must be a list of {kind} IDs, but it holds {_json(value)}.",
        [quote("tara", object_id, field, value)])


def _reference_fields(tara: dict) -> Iterator[tuple[str, str, str, str, object, bool]]:
    """(scenario_id, object_id, field, kind, value, is_list) for every
    item-definition reference."""
    for ts, s in scenarios(tara):
        target = as_dict(s.get("targeted_asset"))
        yield ts, ts, "targeted_asset.asset_id", "asset", target.get("asset_id"), False
        yield ts, ts, "targeted_asset.parent_component", "component", \
            target.get("parent_component"), False
        yield ts, ts, "targeted_asset.associated_connections", "connection", \
            target.get("associated_connections"), True
        yield ts, ts, "associated_damage_scenario.damage_id", "damage", \
            as_dict(s.get("associated_damage_scenario")).get("damage_id"), False
        yield ts, ts, LINKED, "damage", \
            as_dict(s.get("associated_damage_scenario")).get("linked_damage_ids"), True
        for node, path in nodes_with_path(s.get("attack_tree")):
            for key, kind in (("target_component", "component"),
                              ("target_interface", "interface")):
                if key in node:
                    yield (ts, *node_location(ts, node, path, key), kind, node[key], False)
        treatment = as_dict(s.get("proposed_risk_treatment"))
        for r in map(as_dict, as_list(treatment.get("cybersecurity_requirements"))):
            rid = as_id(r.get("requirement_id"))
            for key, is_list in (("target_component", False), ("target_components", True)):
                if key in r:
                    obj, field = (rid, key) if rid else (ts, f"{REQUIREMENTS}.{key}")
                    yield ts, obj, field, "component", r[key], is_list
    for row in map(as_dict, as_list(tara.get(SUMMARY))):
        ts = as_id(row.get("threat_scenario_id"))
        if ts:
            yield ts, ts, f"{SUMMARY}.asset_id", "asset", row.get("asset_id"), False
            yield ts, ts, f"{SUMMARY}.damage_id", "damage", row.get("damage_id"), False


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)


def _a(word: str) -> str:
    """The word with its indefinite article."""
    return f"an {word}" if word[0] in "aeiou" else f"a {word}"
