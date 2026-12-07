"""Stage 4 Final TARA Report Consolidator and JSON Exporter."""
import json
from pathlib import Path
from langchain_core.language_models import BaseChatModel

from tara_generation.impact_determination.impact_evaluator import evaluate_threat_impact
from tara_generation.impact_determination.risk_calculator import calculate_iso_risk
from tara_generation.impact_determination.produce import produce_mitigations
from tara_generation.item import lookup

def generate_tara_report(
    attack_trees_path: Path, 
    item_path: Path, 
    output_path: Path, 
    model: BaseChatModel | None = None
):
    """Parses attack trees and item definitions, computes ISO risks, 
    generates LLM-assisted mitigations, and exports the final TARA report.
    """
    # Load attack trees and item definitions
    trees_data = json.loads(attack_trees_path.read_text(encoding="utf-8"))
    item_bytes = item_path.read_bytes()
    item = lookup.parse_item_definition(item_bytes)
    
    scenarios_output = []
    summary_output = []
    
    for ts in trees_data.get("threat_scenarios", []):
        threat_id = ts["threat_id"]
        asset_id = ts["asset_id"]
        description = ts["description"]
        
        # Extract attack tree nodes and determine aggregated/max feasibility
        attack_tree_data = ts.get("attack_tree")
        nodes = attack_tree_data.get("nodes", []) if attack_tree_data else []
        
        feasibility_order = {"High": 3, "Medium": 2, "Low": 1, "Very Low": 0, "Very low": 0}
        max_f_score = -1
        aggregated_feasibility = None
        
        tree_children = []
        for node in nodes:
            feasibility_obj = node.get("feasibility")
            f_rating = feasibility_obj.get("feasibility_rating") if feasibility_obj else None
            
            if f_rating:
                score = feasibility_order.get(f_rating, feasibility_order.get(f_rating.capitalize(), 0))
                if score > max_f_score:
                    max_f_score = score
                    aggregated_feasibility = f_rating
                    
            if node.get("node_type") == "LEAF_EXPLOIT":
                tree_children.append({
                    "node_id": node["node_id"],
                    "node_type": "LEAF_ATTACK_STEP",
                    "title": node["description"],
                    "target_component": node.get("component_id"),
                    "target_interface": node.get("entry_point"),
                    "attack_potential": {
                        "feasibility_rating": f_rating
                    } if f_rating else None
                })

        # Determine actual SFOP impact ratings and overall impact dynamically
        sfop_ratings = evaluate_threat_impact(item, ts)
        impact_severity = sfop_ratings.get("overall_impact_rating", "Severe")

        damage_links = ts.get("damage_links", [])
        damage_id = damage_links[0]["damage_id"] if damage_links else "DS-01"
        damage_desc = damage_links[0]["description"] if damage_links else description

     # Deterministic Risk Determination
        risk_data = calculate_iso_risk(aggregated_feasibility, impact_severity)

        # LLM Mitigation Proposal via Structured Agent 
        if model:
            mitigation_answer = produce_mitigations(model, item, ts)
            mitigation_proposal = {
                "risk_treatment_option": mitigation_answer.risk_treatment_option,
                "treatment_rationale": mitigation_answer.treatment_rationale,
                "cybersecurity_goals": [g.dict() for g in mitigation_answer.cybersecurity_goals],
                "cybersecurity_requirements": [r.dict() for r in mitigation_answer.cybersecurity_requirements]
            }
        else:
            mitigation_proposal = {
                "risk_treatment_option": risk_data["treatment_decision"],
                "treatment_rationale": risk_data["treatment_rationale"],
                "cybersecurity_goals": [
                    {
                        "goal_id": f"CG-{threat_id.split(':')[-1]}",
                        "description": f"Mitigate risks associated with {threat_id}"
                    }
                ],
                "cybersecurity_requirements": []
            }

        # Assemble Structured Scenario Entry matching reference schema
        scenario_entry = {
            "threat_scenario_id": threat_id,
            "threat_scenario_name": description[:90] + "..." if len(description) > 90 else description,
            "targeted_asset": {
                "asset_id": asset_id,
                "asset_name": ts.get("asset_name", "Targeted Asset"),
                "parent_component": None
            },
            "stride_classification": ["Tampering"],
            "associated_damage_scenario": {
                "damage_id": damage_id,
                "description": damage_desc,
                "impact_ratings": {
                    "overall_impact_rating": impact_severity
                }
            },
            "attack_tree": {
                "node_id": f"{threat_id}-ROOT",
                "node_type": "ROOT_GOAL",
                "aggregated_attack_feasibility": aggregated_feasibility,
                "children": tree_children
            },
            "risk_determination": {
                "overall_impact_rating": impact_severity,
                "aggregated_attack_feasibility": aggregated_feasibility,
                "inherent_risk_level": risk_data["risk_value"],
                "risk_determination_rationale": risk_data["treatment_rationale"]
            },
            "proposed_risk_treatment": mitigation_proposal
        }
        scenarios_output.append(scenario_entry)

        summary_output.append({
            "threat_scenario_id": threat_id,
            "asset_id": asset_id,
            "damage_id": damage_id,
            "inherent_impact": impact_severity,
            "inherent_feasibility": aggregated_feasibility,
            "inherent_risk": risk_data["risk_value"],
            "treatment_decision": mitigation_proposal.get("risk_treatment_option")
        })

    # 6. Export Complete Report
    report = {
        "tara_metadata": {
            "document_id": "TARA-AUTO-GENERATED-01",
            "version": "1.0.0",
            "standard_reference": "ISO/SAE 21434:2021 (Clauses 15 - 16)",
            "item_id": trees_data.get("item_id", "AUTO-ITEM-01")
        },
        "threat_scenarios_and_attack_trees": scenarios_output,
        "traceability_and_risk_summary": summary_output
    }

    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


