"""Deterministic ISO/SAE 21434 SFOP impact and attack-tree feasibility evaluation."""

from __future__ import annotations

import re
from typing import Any

from tara_generation.item import lookup

FEASIBILITY_RANK: dict[str, int] = {
    "very low": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
}

RANK_TO_FEASIBILITY: dict[int, str] = {
    0: "Very Low",
    1: "Low",
    2: "Medium",
    3: "High",
}

IMPACT_RANK: dict[str, int] = {
    "negligible": 0,
    "moderate": 1,
    "major": 2,
    "severe": 3,
}

SFOP_DIMENSIONS: tuple[str, ...] = ("Safety", "Financial", "Operational", "Privacy")


def normalize_feasibility(rating: str | None) -> str | None:
    if not rating or not isinstance(rating, str):
        return None
    cleaned = " ".join(rating.strip().lower().split())
    rank = FEASIBILITY_RANK.get(cleaned)
    return RANK_TO_FEASIBILITY[rank] if rank is not None else None


def normalize_impact(rating: str | None) -> str | None:
    if not rating or not isinstance(rating, str):
        return None
    cleaned = rating.strip().lower()
    if cleaned in IMPACT_RANK:
        return cleaned.capitalize()
    return None


def extract_item_context(item: lookup.JsonObject) -> dict[str, Any]:
    """Extracts metadata, assets, damage scenarios, connections, and components."""
    item_dict: dict[str, Any] = item if isinstance(item, dict) else {}
    meta_block = item_dict.get("item_definition") if isinstance(item_dict.get("item_definition"), dict) else {}
    src = meta_block if any(k in meta_block for k in ("assets", "components", "connections", "interfaces")) else item_dict

    assets_list = [a for a in (src.get("assets") or []) if isinstance(a, dict) and a.get("asset_id")]
    assets_by_id: dict[str, dict[str, Any]] = {a["asset_id"]: a for a in assets_list}

    ds_by_id: dict[str, dict[str, Any]] = {}
    for asset in assets_list:
        for ds in asset.get("damage_scenarios") or []:
            if isinstance(ds, dict) and ds.get("damage_id"):
                ds_by_id[ds["damage_id"]] = {**ds, "source_asset_id": asset.get("asset_id")}

    components_list = [c for c in (src.get("components") or []) if isinstance(c, dict) and c.get("component_id")]
    comp_ids: set[str] = {c["component_id"] for c in components_list}
    asil_levels = [str(c["asil_level"]) for c in components_list if c.get("asil_level")]

    return {
        "item_id": meta_block.get("item_id") or item_dict.get("item_id") or "AUTO-ITEM-01",
        "item_name": meta_block.get("name") or item_dict.get("name") or "Item",
        "version": meta_block.get("version") or item_dict.get("version") or "1.0.0",
        "valid_as_of": meta_block.get("valid_as_of") or item_dict.get("valid_as_of"),
        "target_asil": ", ".join(asil_levels) if asil_levels else "Unspecified",
        "assets_list": assets_list,
        "assets_by_id": assets_by_id,
        "ds_by_id": ds_by_id,
        "comp_ids": comp_ids,
    }


def resolve_targeted_asset(
    threat_scenario: dict[str, Any],
    assets_by_id: dict[str, dict[str, Any]],
    assets_list: list[dict[str, Any]],
    comp_ids: set[str],
) -> dict[str, Any]:
    """Deterministically builds reference-compatible targeted_asset metadata."""
    raw_asset_id = str(threat_scenario.get("asset_id") or "")
    matched_asset: dict[str, Any] | None = None
    direct_asset_match = False

    if raw_asset_id in assets_by_id:
        matched_asset = assets_by_id[raw_asset_id]
        direct_asset_match = True
    else:
        for aid, adata in assets_by_id.items():
            if aid and aid in raw_asset_id:
                matched_asset = adata
                direct_asset_match = True
                break

    if matched_asset is None:
        for link in threat_scenario.get("damage_links") or []:
            if isinstance(link, dict) and link.get("source_asset_id") in assets_by_id:
                matched_asset = assets_by_id[link["source_asset_id"]]
                break

    if matched_asset is None:
        for ev in threat_scenario.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            m = re.match(r"^/assets/(\d+)", str(ev.get("pointer") or ""))
            if m:
                idx = int(m.group(1))
                if 0 <= idx < len(assets_list):
                    matched_asset = assets_list[idx]
                    break

    asset_name = str(threat_scenario.get("asset_name") or "")
    name_comp_hits = [cid for cid in sorted(comp_ids) if cid in asset_name]

    parent_comp: str | None = None
    if len(name_comp_hits) == 1:
        parent_comp = name_comp_hits[0]
    elif matched_asset and matched_asset.get("parent_component") in comp_ids:
        parent_comp = str(matched_asset["parent_component"])

    associated_connections = (
        list(matched_asset.get("associated_connections") or [])
        if (matched_asset and direct_asset_match)
        else []
    )

    compromised_properties: list[str] = []
    for req in threat_scenario.get("requirements") or []:
        if isinstance(req, dict) and req.get("security_property"):
            prop = str(req["security_property"]).strip().capitalize()
            if prop not in compromised_properties:
                compromised_properties.append(prop)
    if not compromised_properties and matched_asset:
        for prop in matched_asset.get("cybersecurity_properties") or []:
            p_str = str(prop).strip().capitalize()
            if p_str not in compromised_properties:
                compromised_properties.append(p_str)

    return {
        "asset_id": raw_asset_id or (matched_asset["asset_id"] if matched_asset else "UNKNOWN-ASSET"),
        "asset_name": asset_name or (matched_asset.get("name") if matched_asset else "Targeted Asset"),
        "parent_component": parent_comp,
        "associated_connections": associated_connections,
        "compromised_properties": compromised_properties,
    }


def evaluate_attack_tree_reference_shape(
    threat_scenario: dict[str, Any],
    attack_tree_data: dict[str, Any] | None,
    *,
    and_rule: str = "min",
) -> dict[str, Any]:
    """Evaluates gate feasibility deterministically and formats reference-compatible attack_tree."""
    nodes = [n for n in ((attack_tree_data or {}).get("nodes") or []) if isinstance(n, dict) and n.get("node_id")]
    children_map: dict[str | None, list[dict[str, Any]]] = {}
    for node in nodes:
        children_map.setdefault(node.get("parent_node_id"), []).append(node)
    for siblings in children_map.values():
        siblings.sort(key=lambda n: (n.get("sequence_order", 0), str(n.get("node_id", ""))))

    leaf_nodes: list[dict[str, Any]] = []
    gate_summary: list[dict[str, Any]] = []

    def eval_node(node: dict[str, Any], seen: frozenset[str]) -> int | None:
        nid = str(node["node_id"])
        ntype = str(node.get("node_type") or "UNKNOWN")
        if nid in seen:
            return None
        next_seen = seen | {nid}
        kids = children_map.get(nid, [])

        if ntype == "LEAF_EXPLOIT":
            feas_obj = node.get("feasibility") if isinstance(node.get("feasibility"), dict) else {}
            norm_feas = normalize_feasibility(feas_obj.get("feasibility_rating"))
            rank = FEASIBILITY_RANK[norm_feas.lower()] if norm_feas else None
            assumptions = node.get("assumptions") or []
            tech_parts = []
            if node.get("description"):
                tech_parts.append(str(node["description"]))
            if assumptions:
                tech_parts.append("Assumptions: " + "; ".join(str(a) for a in assumptions))

            leaf_nodes.append(
                {
                    "node_id": nid,
                    "parent_node_id": node.get("parent_node_id"),
                    "node_type": "LEAF_ATTACK_STEP",
                    "title": node.get("description") or nid,
                    "target_component": node.get("component_id"),
                    "target_interface": node.get("entry_point"),
                    "vulnerability_reference": feas_obj.get("rationale"),
                    "technical_detail": " ".join(tech_parts) if tech_parts else None,
                    "attack_potential": (
                        {"feasibility_rating": norm_feas} if norm_feas else None
                    ),
                }
            )
            return rank

        child_ranks = [r for kid in kids if (r := eval_node(kid, next_seen)) is not None]
        if ntype == "AND_GATE":
            agg_rank = (max(child_ranks) if and_rule == "max" else min(child_ranks)) if child_ranks else None
        else:
            agg_rank = max(child_ranks) if child_ranks else None

        gate_summary.append(
            {
                "node_id": nid,
                "parent_node_id": node.get("parent_node_id"),
                "node_type": ntype,
                "aggregated_feasibility": RANK_TO_FEASIBILITY[agg_rank] if agg_rank is not None else None,
            }
        )
        return agg_rank

    roots = children_map.get(None, [])
    root_node = roots[0] if roots else {}
    root_ranks = [r for r_node in roots if (r := eval_node(r_node, frozenset())) is not None]
    overall_rank = max(root_ranks) if root_ranks else None
    overall_feasibility = RANK_TO_FEASIBILITY[overall_rank] if overall_rank is not None else None

    root_type = str(root_node.get("node_type") or "ROOT")
    root_children = children_map.get(str(root_node.get("node_id")), []) if root_node else []
    if root_type == "AND_GATE" or (len(root_children) == 1 and root_children[0].get("node_type") == "AND_GATE"):
        gate_label = "AND"
    else:
        gate_label = "OR"

    return {
        "node_id": f"{threat_scenario.get('threat_id', 'THREAT')}-ROOT",
        "node_type": "ROOT_GOAL",
        "gate": gate_label,
        "title": threat_scenario.get("description") or root_node.get("description") or "Attack Tree Root",
        "aggregated_attack_potential_score": None,
        "aggregated_attack_feasibility": overall_feasibility,
        "critical_attack_path": [],
        "children": leaf_nodes,
        "gate_aggregation_rule": f"OR/ROOT=max, AND={and_rule}",
        "gate_nodes": gate_summary,
    }


def evaluate_threat_impact(item: lookup.JsonObject, threat_scenario: dict[str, Any]) -> dict[str, Any]:
    """Deterministically builds reference-shaped damage scenario and SFOP impact ratings."""
    ctx = extract_item_context(item)
    ds_by_id: dict[str, dict[str, Any]] = ctx["ds_by_id"]
    damage_links = [d for d in (threat_scenario.get("damage_links") or []) if isinstance(d, dict)]

    if not damage_links:
        return {
            "has_damage_link": False,
            "linked_damage_ids": [],
            "overall_impact_rating": None,
            "associated_damage_scenario": {
                "damage_id": None,
                "description": None,
                "impact_ratings": {
                    dim: {"rating": None, "justification": "No linked damage scenario in threat scenario."}
                    for dim in SFOP_DIMENSIONS
                }
                | {"overall_impact_rating": None},
            },
        }

    sfop_max_rank: dict[str, int] = {dim: -1 for dim in SFOP_DIMENSIONS}
    sfop_best_rating: dict[str, str | None] = {dim: None for dim in SFOP_DIMENSIONS}
    sfop_justifications: dict[str, list[str]] = {dim: [] for dim in SFOP_DIMENSIONS}
    overall_rank = -1
    overall_rating: str | None = None
    linked_ids: list[str] = []
    descriptions: list[str] = []

    for link in damage_links:
        did = link.get("damage_id")
        if isinstance(did, str) and did not in linked_ids:
            linked_ids.append(did)

        ds_record: dict[str, Any] = ds_by_id.get(did, {}) if isinstance(did, str) else {}
        if not ds_record and isinstance(did, str):
            try:
                element = lookup.inspect_item_element(item, did)
                if isinstance(element, dict) and isinstance(element.get("record"), dict):
                    ds_record = element["record"]
            except Exception:
                ds_record = {}

        desc = str(link.get("description") or ds_record.get("description") or "")
        if desc and desc not in descriptions:
            descriptions.append(desc)

        sfop_src = ds_record.get("expected_sfop_impact") or {}
        for dim in SFOP_DIMENSIONS:
            raw_val = sfop_src.get(dim)
            raw_rating = raw_val.get("rating") if isinstance(raw_val, dict) else raw_val
            norm_r = normalize_impact(raw_rating)
            if norm_r is not None:
                r_rank = IMPACT_RANK[norm_r.lower()]
                if r_rank > sfop_max_rank[dim]:
                    sfop_max_rank[dim] = r_rank
                    sfop_best_rating[dim] = norm_r
                if r_rank > overall_rank:
                    overall_rank = r_rank
                    overall_rating = norm_r
                sfop_justifications[dim].append(f"{did or 'Linked DS'}: {norm_r} impact.")

    impact_ratings_obj: dict[str, Any] = {}
    for dim in SFOP_DIMENSIONS:
        r_val = sfop_best_rating[dim]
        just = (
            " ".join(sfop_justifications[dim])
            if sfop_justifications[dim]
            else f"No {dim} rating recorded for linked damage scenario."
        )
        impact_ratings_obj[dim] = {"rating": r_val, "justification": just}
    impact_ratings_obj["overall_impact_rating"] = overall_rating

    return {
        "has_damage_link": True,
        "linked_damage_ids": linked_ids,
        "overall_impact_rating": overall_rating,
        "associated_damage_scenario": {
            "damage_id": linked_ids[0] if linked_ids else None,
            "linked_damage_ids": linked_ids,
            "description": " | ".join(descriptions) if descriptions else None,
            "impact_ratings": impact_ratings_obj,
        },
    }