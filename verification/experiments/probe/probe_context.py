"""Objects of the focused probe and the context of each one.

An object is a leaf attack step or a cybersecurity requirement of a dev
scenario. The context is selected from the object and the documents alone;
nothing here reads a label.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

DEV_SCENARIOS = ("TS-BRK-01", "TS-BRK-04", "TS-OTA-02")
# The only splits the probe accepts, as the last parts of the path.
ALLOWED_SPLITS = (("v1", "dev"), ("dev-ext", "tune", "dev"))
REFUSED_PARTS = {"test", "holdout"}
SECTION_RE = re.compile(r"(?m)^(?=\d+\.(?:\d+\.)? )")


class ProbeError(Exception):
    pass


def check_split(split: Path) -> Path:
    parts = Path(split).resolve().parts
    if REFUSED_PARTS & {p.lower() for p in parts}:
        raise ProbeError(f"{split}: the probe never reads a test or holdout split")
    if not any(parts[-len(tail):] == tail for tail in ALLOWED_SPLITS):
        raise ProbeError(f"{split}: the probe accepts only {ALLOWED_SPLITS}")
    return Path(split)


@dataclass(frozen=True)
class Case:
    case_id: str
    tara_text: str
    item_text: str
    spec_text: str

    @property
    def tara(self) -> dict:
        return json.loads(self.tara_text)

    @property
    def item(self) -> dict:
        return json.loads(self.item_text)


def load_case(split: Path, case_id: str) -> Case:
    d = check_split(split) / "cases" / case_id
    return Case(case_id, *((d / n).read_text("utf-8") for n in (
        "tara.json", "item-definition.json", "functional-specification.txt")))


@dataclass(frozen=True)
class Unit:
    scenario_id: str
    object_id: str
    kind: str  # "step" or "requirement"
    obj: dict
    ancestors: tuple[dict, ...]
    scenario: dict


def _walk(node: dict, above: tuple[dict, ...] = ()):
    yield node, above
    for child in node.get("children") or []:
        yield from _walk(child, (*above, node))


def units(tara: dict) -> dict[str, Unit]:
    """Leaf steps and requirements of the dev scenarios, by object ID."""
    out = {}
    for s in tara["threat_scenarios_and_attack_trees"]:
        sid = s["threat_scenario_id"]
        if sid not in DEV_SCENARIOS:
            continue
        for node, above in _walk(s["attack_tree"]):
            if not node.get("children"):
                out[node["node_id"]] = Unit(sid, node["node_id"], "step", node, above, s)
        for r in s["proposed_risk_treatment"].get("cybersecurity_requirements") or []:
            out[r["requirement_id"]] = Unit(sid, r["requirement_id"], "requirement", r, (), s)
    return out


def target_components(unit: Unit) -> set[str]:
    """The object's target component. For a requirement also those of the
    scenario's attack steps, so that a requirement on the wrong component does
    not hide the one it should protect."""
    found = {unit.obj.get("target_component")}
    if unit.kind == "requirement":
        found |= {n.get("target_component") for n, _ in _walk(unit.scenario["attack_tree"])}
    return found - {None}


def item_excerpt(item: dict, unit: Unit) -> dict:
    comps = target_components(unit)
    connections = [c for c in item["connections"]
                   if comps & {c.get("source_component"), c.get("target_component")}]
    ids = {c["connection_id"] for c in connections}
    return {
        "modeling_assumptions": item["item_definition"].get("modeling_assumptions"),
        "components": [c for c in item["components"] if c["component_id"] in comps],
        "connections": connections,
        "interfaces": [i for i in item["interfaces"] if i.get("connection_id") in ids
                       or i["interface_id"] == unit.obj.get("target_interface")],
    }


def spec_excerpt(spec: str, unit: Unit) -> str:
    """Every section 2.x that names a target component."""
    comps = target_components(unit)
    return "".join(s for s in SECTION_RE.split(spec)
                   if re.match(r"2\.\d+\. ", s) and any(c in s for c in comps))


def tara_context(tara: dict, unit: Unit) -> dict:
    s = unit.scenario
    return {
        "threat_scenario": {k: s.get(k) for k in (
            "threat_scenario_id", "threat_scenario_name", "targeted_asset",
            "stride_classification", "associated_damage_scenario")},
        "attack_tree_nodes_above": [{k: v for k, v in n.items() if k != "children"}
                                    for n in unit.ancestors],
        "cybersecurity_goals": s["proposed_risk_treatment"].get("cybersecurity_goals"),
        "methodology": tara["tara_metadata"]["methodology"],
    }


def build_messages(system_prompt: str, case: Case, unit: Unit) -> list[dict]:
    def dump(x):
        return json.dumps(x, indent=2, ensure_ascii=False)

    parts = (("OBJECT TO CHECK", dump(unit.obj)),
             ("TARA CONTEXT", dump(tara_context(case.tara, unit))),
             ("ITEM DEFINITION (excerpt)", dump(item_excerpt(case.item, unit))),
             ("FUNCTIONAL SPECIFICATION (excerpt)", spec_excerpt(case.spec_text, unit).rstrip()))
    return [{"role": "system", "content": system_prompt},
            {"role": "user", "content": "\n\n".join(f"=== {t} ===\n{b}" for t, b in parts)}]
