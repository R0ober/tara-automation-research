"""Units of the decomposed reviewer and the context of each one.

A unit is one object of the TARA that one checker looks at. The units and
their context are chosen from the TARA, the item definition and the
specification alone, by the rules in
docs/experiments/2026-12-27-reviewer-d-design.md, section 2.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from ..evidence import id_occurs

SECTION_RE = re.compile(r"(?m)^(?=\d+\.(?:\d+\.)? )")
# The text of an attack step. Attack potential values are left out: the rule
# reviewer checks them, and without them more cases share a request.
STEP_FIELDS = ("title", "target_component", "target_interface", "vulnerability_reference",
               "technical_detail", "scoring_basis")
STEP_PROSE = ("vulnerability_reference", "technical_detail", "scoring_basis")
FACTORS = ("elapsed_time", "specialist_expertise", "knowledge_of_item",
           "window_of_opportunity", "equipment")


@dataclass(frozen=True)
class Unit:
    scenario_id: str
    object_id: str
    fields: tuple[str, ...]  # fields that a finding may name
    parts: tuple[tuple[str, str], ...]  # (heading, text) of the user message


def dump(value) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


def walk(node, above: tuple[dict, ...] = ()):
    """(node, nodes above it) for every attack-tree node."""
    if not isinstance(node, dict):
        return
    yield node, above
    for child in node.get("children") or []:
        yield from walk(child, (*above, node))


def scenario_head(scenario: dict) -> dict:
    return {k: scenario[k] for k in ("threat_scenario_id", "threat_scenario_name",
                                     "targeted_asset", "stride_classification")
            if scenario.get(k) is not None}


def named_components(item: dict, target: str | None, text: str) -> set[str]:
    """The target component and every component whose ID occurs in text."""
    known = {c.get("component_id") for c in item.get("components") or []} - {None}
    return {c for c in known if c == target or id_occurs(c, text)}


def item_excerpt(item: dict, components: set[str], interfaces: set[str | None]) -> dict:
    """The components, every connection that starts or ends at one of them, and
    the interfaces of these connections and the given interfaces."""
    connections = [c for c in item.get("connections") or []
                   if components & {c.get("source_component"), c.get("target_component")}]
    ids = {c.get("connection_id") for c in connections}
    return {
        "modeling_assumptions": (item.get("item_definition") or {}).get("modeling_assumptions"),
        "components": [c for c in item.get("components") or []
                       if c.get("component_id") in components],
        "connections": connections,
        "interfaces": [i for i in item.get("interfaces") or []
                       if i.get("connection_id") in ids or i.get("interface_id") in interfaces],
    }


def spec_excerpt(spec: str, components: set[str]) -> str:
    """Every section 2.x that names one of the components."""
    return "".join(s for s in SECTION_RE.split(spec)
                   if re.match(r"2\.\d+\. ", s) and any(id_occurs(c, s) for c in components))


def attack_steps(tara: dict):
    """(scenario, node, object, TARA context) for every attack-tree node
    without children that has step text."""
    for s in tara.get("threat_scenarios_and_attack_trees") or []:
        for node, above in walk(s.get("attack_tree")):
            if node.get("children") or not any(node.get(k) for k in STEP_PROSE):
                continue
            step = {k: node[k] for k in ("node_id", *STEP_FIELDS) if node.get(k) is not None}
            yield s, node, step, {"threat_scenario": scenario_head(s),
                                  "titles_of_nodes_above": [n.get("title") for n in above]}


def feasibility_units(tara: dict, item: dict, spec: str) -> list[Unit]:
    """One unit per attack step, with the parts of the documents about the
    components that the step targets or names."""
    out = []
    for s, node, step, context in attack_steps(tara):
        components = named_components(item, node.get("target_component"), dump(step))
        out.append(Unit(
            s["threat_scenario_id"], node["node_id"],
            tuple(k for k in STEP_FIELDS if k in step),
            (("OBJECT TO CHECK", dump(step)),
             ("TARA CONTEXT", dump(context)),
             ("ITEM DEFINITION (excerpt)",
              dump(item_excerpt(item, components, {node.get("target_interface")}))),
             ("FUNCTIONAL SPECIFICATION (excerpt)",
              spec_excerpt(spec, components).rstrip()))))
    return out


def claim_units(tara: dict, item: dict, spec: str) -> list[Unit]:
    """One unit per attack step, with both documents in full: an excerpt cannot
    show that the documents do not mention something."""
    return [Unit(s["threat_scenario_id"], node["node_id"],
                 tuple(k for k in STEP_FIELDS if k in step),
                 (("OBJECT TO CHECK", dump(step)),
                  ("TARA CONTEXT", dump(context)),
                  ("ITEM DEFINITION", dump(item)),
                  ("FUNCTIONAL SPECIFICATION", spec.rstrip())))
            for s, node, step, context in attack_steps(tara)]


def rationale_units(tara: dict, item: dict, spec: str) -> list[Unit]:
    """One unit per node with rated factors and a scoring_basis, with the factor
    tables of the TARA. The fields are the names of the node's rated factors;
    the scores are left out, because the rule reviewer checks them."""
    tables = ((tara.get("tara_metadata") or {}).get("methodology") or {}).get(
        "attack_potential_parameters")
    out = []
    for s in tara.get("threat_scenarios_and_attack_trees") or []:
        for node, _ in walk(s.get("attack_tree")):
            rated = {f: {"label": v["label"]} for f in FACTORS
                     if isinstance(v := (node.get("attack_potential") or {}).get(f), dict)
                     and v.get("label") is not None}
            if not rated or not node.get("scoring_basis"):
                continue
            out.append(Unit(
                s["threat_scenario_id"], node["node_id"], tuple(rated),
                (("OBJECT TO CHECK", dump({"node_id": node["node_id"],
                                           "attack_potential": rated,
                                           "scoring_basis": node["scoring_basis"]})),
                 ("TARA CONTEXT (factor tables)",
                  dump({"attack_potential_parameters": tables})))))
    return out


def control_units(tara: dict, item: dict, spec: str) -> list[Unit]:
    """One unit per cybersecurity requirement, with its goals, the damage and
    the attack steps of its scenario, and the parts of the documents about the
    components that the requirement or a step targets or names."""
    steps: dict[str, list[tuple[dict, dict]]] = {}
    for s, node, step, _ in attack_steps(tara):
        # scoring_basis explains ratings, which are not shown here.
        steps.setdefault(s["threat_scenario_id"], []).append(
            (node, {k: v for k, v in step.items() if k != "scoring_basis"}))
    out = []
    for s in tara.get("threat_scenarios_and_attack_trees") or []:
        treatment = s.get("proposed_risk_treatment") or {}
        own = steps.get(s["threat_scenario_id"], [])
        context = {"threat_scenario": scenario_head(s),
                   "damage_scenario": (s.get("associated_damage_scenario") or {}).get(
                       "description"),
                   "cybersecurity_goals": treatment.get("cybersecurity_goals"),
                   "attack_steps": [step for _, step in own]}
        for req in treatment.get("cybersecurity_requirements") or []:
            components = named_components(item, req.get("target_component"), dump(req))
            for node, step in own:
                components |= named_components(item, node.get("target_component"), dump(step))
            interfaces = {node.get("target_interface") for node, _ in own}
            out.append(Unit(
                s["threat_scenario_id"], req["requirement_id"], ("description",),
                (("OBJECT TO CHECK", dump(req)),
                 ("TARA CONTEXT", dump(context)),
                 ("ITEM DEFINITION (excerpt)",
                  dump(item_excerpt(item, components, interfaces))),
                 ("FUNCTIONAL SPECIFICATION (excerpt)",
                  spec_excerpt(spec, components).rstrip()))))
    return out
