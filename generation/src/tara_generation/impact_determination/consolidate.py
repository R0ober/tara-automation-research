"""Stage 4 TARA Consolidator matching reference-tara.json structure."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from langchain_core.language_models import BaseChatModel

from tara_generation.impact_determination.impact_evaluator import (
    evaluate_attack_tree_reference_shape,
    evaluate_threat_impact,
    extract_item_context,
    resolve_targeted_asset,
)
from tara_generation.impact_determination.produce import produce_mitigations
from tara_generation.impact_determination.risk_calculator import RISK_MATRIX, calculate_iso_risk
from tara_generation.item import lookup

PROPERTY_TO_STRIDE: dict[str, str] = {
    "confidentiality": "Information Disclosure",
    "integrity": "Tampering",
    "authenticity": "Spoofing",
    "availability": "Denial of Service",
}


def derive_stride_classification(threat_scenario: dict[str, Any]) -> list[str]:
    """Deterministically derives STRIDE categories from scenario security properties."""
    categories: list[str] = []
    for req in threat_scenario.get("requirements") or []:
        if not isinstance(req, dict):
            continue
        prop = str(req.get("security_property") or "").strip().lower()
        mapped = PROPERTY_TO_STRIDE.get(prop)
        if mapped and mapped not in categories:
            categories.append(mapped)
    return categories if categories else ["Unspecified"]


def sanitize_mitigation_proposal(
    mitigation_answer: Any,
    valid_component_ids: set[str],
) -> dict[str, Any]:
    """Deduplicates goal/requirement IDs and normalizes reference treatment fields."""
    seen_goal_ids: set[str] = set()
    goals: list[dict[str, Any]] = []
    for idx, g in enumerate(getattr(mitigation_answer, "cybersecurity_goals", []) or [], start=1):
        g_dict = g.model_dump() if hasattr(g, "model_dump") else dict(g)
        gid = str(g_dict.get("goal_id") or f"CG-{idx:02d}")
        if gid in seen_goal_ids:
            gid = f"{gid}-{idx}"
        seen_goal_ids.add(gid)
        goals.append({"goal_id": gid, "description": str(g_dict.get("description") or "")})

    seen_req_ids: set[str] = set()
    reqs: list[dict[str, Any]] = []
    for idx, r in enumerate(getattr(mitigation_answer, "cybersecurity_requirements", []) or [], start=1):
        r_dict = r.model_dump() if hasattr(r, "model_dump") else dict(r)
        rid = str(r_dict.get("requirement_id") or f"CSR-{idx:02d}")
        if rid in seen_req_ids:
            rid = f"{rid}-{idx}"
        seen_req_ids.add(rid)
        tcomp = str(r_dict.get("target_component") or "UNSPECIFIED")
        desc = str(r_dict.get("description") or "")
        if tcomp not in valid_component_ids:
            desc = f"[Target note: {tcomp}] {desc}"
        reqs.append({"requirement_id": rid, "target_component": tcomp, "description": desc})

    option = str(getattr(mitigation_answer, "risk_treatment_option", "Reduce") or "Reduce")
    return {
        "risk_treatment_option": option,
        "cybersecurity_goals": goals,
        "cybersecurity_requirements": reqs,
        "target_residual_feasibility": None,
        "target_residual_risk_value": None,
        "target_residual_risk_level": None,
        "residual_risk_status": "Unassessed pending verification of the proposed controls.",
    }


def generate_tara_report(
    attack_trees_path: Path,
    item_path: Path,
    output_path: Path,
    model: BaseChatModel | None = None,
    *,
    and_gate_rule: str = "min",
) -> None:
    """Deterministically computes impact/risk/tree; calls LLM only for risk treatment."""
    trees_data = json.loads(attack_trees_path.read_text(encoding="utf-8"))
    item_bytes = item_path.read_bytes()
    item = lookup.parse_item_definition(item_bytes)
    ctx = extract_item_context(item)

    scenarios_output: list[dict[str, Any]] = []
    summary_output: list[dict[str, Any]] = []

    for ts in trees_data.get("threat_scenarios") or []:
        if not isinstance(ts, dict):
            continue
        threat_id = str(ts["threat_id"])
        description = str(ts.get("description") or "")
        targeted_asset = resolve_targeted_asset(
            ts, ctx["assets_by_id"], ctx["assets_list"], ctx["comp_ids"]
        )
        stride_list = derive_stride_classification(ts)
        tree_obj = evaluate_attack_tree_reference_shape(ts, ts.get("attack_tree"), and_rule=and_gate_rule)
        agg_feasibility = tree_obj["aggregated_attack_feasibility"]

        impact_eval = evaluate_threat_impact(item, ts)
        has_damage_link = impact_eval["has_damage_link"]
        overall_impact = impact_eval["overall_impact_rating"]

        risk_det = calculate_iso_risk(
            agg_feasibility,
            overall_impact,
            has_damage_link=has_damage_link,
        )

        if model is not None:
            deterministic_context = {
                "threat_scenario_id": threat_id,
                "targeted_asset": targeted_asset,
                "stride_classification": stride_list,
                "description": description,
                "assumptions": ts.get("assumptions") or [],
                "associated_damage_scenario": impact_eval["associated_damage_scenario"],
                "attack_tree": tree_obj,
                "risk_determination": risk_det,
            }
            mitigation_answer = produce_mitigations(model, item, deterministic_context)
            treatment_obj = sanitize_mitigation_proposal(mitigation_answer, ctx["comp_ids"])
        else:
            default_opt = "Reduce" if has_damage_link else "Retain"
            treatment_obj = {
                "risk_treatment_option": default_opt,
                "cybersecurity_goals": [
                    {
                        "goal_id": f"CG-{threat_id.split(':')[-1]}",
                        "description": f"Address risk for {threat_id}",
                    }
                ],
                "cybersecurity_requirements": [],
                "target_residual_feasibility": None,
                "target_residual_risk_value": None,
                "target_residual_risk_level": None,
                "residual_risk_status": "Unassessed pending verification of the proposed controls.",
            }

        scenario_entry = {
            "threat_scenario_id": threat_id,
            "threat_scenario_name": description[:90] + "..." if len(description) > 90 else description,
            "targeted_asset": targeted_asset,
            "stride_classification": stride_list,
            "associated_damage_scenario": impact_eval["associated_damage_scenario"],
            "attack_tree": tree_obj,
            "risk_determination": risk_det,
            "proposed_risk_treatment": treatment_obj,
        }
        scenarios_output.append(scenario_entry)

        goal_ids = [g["goal_id"] for g in treatment_obj["cybersecurity_goals"] if g.get("goal_id")]
        opt = treatment_obj["risk_treatment_option"]
        decision_str = f"{opt} ({', '.join(goal_ids)})" if goal_ids else opt
        vulns = [
            str(child["vulnerability_reference"])
            for child in tree_obj["children"]
            if child.get("vulnerability_reference")
        ]

        summary_output.append(
            {
                "threat_scenario_id": threat_id,
                "asset_id": targeted_asset["asset_id"],
                "damage_id": impact_eval["associated_damage_scenario"]["damage_id"],
                "primary_vulnerabilities_exploited": vulns,
                "inherent_impact": risk_det["overall_impact_rating"],
                "inherent_feasibility": risk_det["aggregated_attack_feasibility"],
                "inherent_risk": risk_det["inherent_risk_level"],
                "assessment_basis": risk_det["risk_determination_rationale"],
                "treatment_decision": decision_str,
                "residual_feasibility": treatment_obj["target_residual_feasibility"],
                "residual_risk": treatment_obj["target_residual_risk_level"],
            }
        )

    report = {
        "tara_metadata": {
            "document_id": f"TARA-{ctx['item_id']}",
            "version": "1.0.0",
            "date": datetime.now(UTC).strftime("%Y-%m-%d"),
            "standard_reference": "ISO/SAE 21434:2021 (Clauses 15.3 - 15.9)",
            "item_id": ctx["item_id"],
            "item_name": ctx["item_name"],
            "target_asil": ctx["target_asil"],
            "methodology": {
                "impact_rating_method": "ISO/SAE 21434 Annex F (Safety, Financial, Operational, Privacy - SFOP)",
                "impact_levels": ["Negligible", "Moderate", "Major", "Severe"],
                "attack_feasibility_method": "Qualitative gate aggregation over threat scenario attack trees",
                "tree_aggregation_rules": {
                    "AND_gate": f"Aggregated via {and_gate_rule} across child branches.",
                    "OR_gate": "Aggregated via max across child branches.",
                },
                "risk_matrix": RISK_MATRIX,
            },
            "assessment_status": "Deterministic risk/impact with LLM-proposed risk treatment.",
            "item_definition_version": ctx["version"],
        },
        "threat_scenarios_and_attack_trees": scenarios_output,
        "traceability_and_risk_summary": summary_output,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")