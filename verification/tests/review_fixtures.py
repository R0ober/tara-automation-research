"""Small split directories and findings for reviewer and evaluation tests."""

import json
from pathlib import Path

from tara_verification.evaluation.match import locations

ITEM = {
    "item_definition": {"item_id": "ITEM-1", "name": "Demo item"},
    "components": [{"component_id": "COMP-A", "name": "Alpha  unit",
                    "interfaces": ["INT-X"]}],
    "interfaces": [{"interface_id": "INT-X", "name": "Debug header", "connection_id": "CONN-1"}],
    "connections": [{"connection_id": "CONN-1", "name": "Bus"}],
}
SPEC = "The Alpha unit exposes a debug header.\nIt is   disabled in production.\n"


def tara(target="COMP-A", score=15):
    return {
        "tara_metadata": {"version": "1.0.0", "methodology": {
            "feasibility_mapping": {"14-19": "Low"},
            "risk_matrix": {"Severe": {"Low": 4}}}},
        "threat_scenarios_and_attack_trees": [{
            "threat_scenario_id": "TS-1",
            "targeted_asset": {"asset_id": "ASSET-1", "associated_connections": ["CONN-1"]},
            "attack_tree": {"node_id": "AT-1-ROOT", "children": [{
                "node_id": "AT-1-B1", "target_component": target,
                "attack_potential": {"total_score": score, "feasibility_rating": "Low"}}]},
            "risk_determination": {"inherent_risk_value": 4},
            "proposed_risk_treatment": {"cybersecurity_requirements": [
                {"requirement_id": "CSR-1.2", "target_component": "COMP-A"}]},
        }],
        "traceability_and_risk_summary": [
            {"threat_scenario_id": "TS-1", "inherent_risk": "4 / 5", "residual_risk": None}],
    }


def make_split(root: Path, cases: dict[str, dict]) -> Path:
    split = root / "dev"
    (split / "context").mkdir(parents=True)
    (split / "context" / "item-definition.json").write_text(json.dumps(ITEM, indent=2), "utf-8")
    (split / "context" / "functional-specification.txt").write_text(SPEC, "utf-8")
    for cid, doc in cases.items():
        d = split / "cases" / cid
        d.mkdir(parents=True)
        (d / "tara.json").write_text(json.dumps(doc, indent=2) + "\n", "utf-8")
    return split


def finding(object_id="AT-1-B1", field="target_component", category="contradiction",
            scenario_id="TS-1", evidence=None):
    return {"category": category,
            "location": {"scenario_id": scenario_id, "object_id": object_id, "field": field},
            "claim": "Something is wrong.",
            "evidence": evidence or [{"document": "tara", "object_id": object_id,
                                      "field": field, "quote": "COMP-B", "relation": "quote"}]}


def matches(finding, defect) -> bool:
    """The evaluation's main match rule for one finding and one defect:
    category, scenario_id and object_id (ADR 0001)."""
    loc = finding.location
    return (finding.category == defect.category
            and (loc.scenario_id, loc.object_id) in locations(defect))
