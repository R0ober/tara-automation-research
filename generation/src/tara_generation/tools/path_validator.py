
"""Deterministic validation tools for Stage 3 Attack Paths and Trees against Item Definitions."""
import sqlite3
from pathlib import Path

from typing import Any
from tara_generation.tools.item_definition import inspect_item_element, get_related_elements

JsonObject = dict[str, Any]


def _normalize_component_id(item: JsonObject, comp_id: str) -> str:
    """Resolves sub-instance IDs (e.g., COMP-EMBA-FL) to their parent component ID (COMP-EMBA)."""
    if not comp_id:
        return comp_id
    for comp in item.get("components", []):
        if comp["component_id"] == comp_id:
            return comp_id
        for inst in comp.get("instances", []):
            if inst.get("instance_id") == comp_id:
                return comp["component_id"]
    return comp_id


def verify_attack_tree_node(item: JsonObject, component_id: str, entry_point: str) -> dict[str, Any]:
    """Deterministically verifies whether a component and its sub-instances possess the declared interface."""
    norm_comp = _normalize_component_id(item, component_id)
    try:
        element = inspect_item_element(item, norm_comp)
    except ValueError as e:
        return {"valid": False, "error": f"Invalid component ID '{component_id}': {e}"}

    record = element["record"]
    interfaces = record.get("interfaces", [])

    if entry_point:
        matching_interfaces = [iface for iface in interfaces if entry_point.lower() in iface.lower()]
        if not matching_interfaces:
            return {
                "valid": False,
                "error": (
                    f"Component '{component_id}' (parent: '{norm_comp}') does not declare interface/entry point '{entry_point}'. "
                    f"Available interfaces: {interfaces}"
                ),
            }

    return {"valid": True, "component_id": norm_comp, "matched_interfaces": interfaces}


def verify_trust_zone_traversal(item: JsonObject, source_comp_id: str, target_comp_id: str) -> dict[str, Any]:
    """Validates whether a network traversal or connection path between two components (or instances) 
    is supported by connections, trust zones, and diagnostic routing in item-definition.json.
    """
    norm_source = _normalize_component_id(item, source_comp_id)
    norm_target = _normalize_component_id(item, target_comp_id)

    try:
        source_elem = inspect_item_element(item, norm_source)
        target_elem = inspect_item_element(item, norm_target)
    except ValueError as e:
        return {"valid": False, "error": f"Component/Actor lookup failed: {e}"}

    source_zone = source_elem["record"].get("trust_zone", "External_Untrusted_Zone")
    target_zone = target_elem["record"].get("trust_zone", "External_Untrusted_Zone")

    if norm_source == norm_target:
        return {
            "valid": True,
            "source_zone": source_zone,
            "target_zone": target_zone,
            "connection_id": None,
            "note": "Intra-component pivot within the same trust zone.",
        }

    # 1. Check explicit connections and diagnostic routes
    for conn in item.get("connections", []):
        participants = {conn.get("source_component"), conn.get("target_component")}
        participants.update(conn.get("adjacent_components", []))
        participants.discard(None)

        if norm_source in participants and norm_target in participants:
            return {
                "valid": True,
                "source_zone": source_zone,
                "target_zone": target_zone,
                "crosses_trust_zone": source_zone != target_zone,
                "connection_id": conn["connection_id"],
                "medium": conn.get("medium"),
            }

        diag = conn.get("diagnostic_access", {})
        if norm_source == conn.get("source_component"):
            for route in diag.get("downstream_routes", []):
                if route.get("target_component") == norm_target:
                    return {
                        "valid": True,
                        "source_zone": source_zone,
                        "target_zone": target_zone,
                        "crosses_trust_zone": source_zone != target_zone,
                        "connection_id": route.get("via_connection", conn["connection_id"]),
                        "protocol": route.get("protocol"),
                    }

    # 2. Check interface endpoints
    for iface in item.get("interfaces", []):
        endpoints = set(iface.get("endpoints", []))
        if norm_source in endpoints and norm_target in endpoints:
            return {
                "valid": True,
                "source_zone": source_zone,
                "target_zone": target_zone,
                "crosses_trust_zone": source_zone != target_zone,
                "connection_id": iface.get("connection_id"),
            }

    return {
        "valid": False,
        "source_zone": source_zone,
        "target_zone": target_zone,
        "error": f"No valid connection path links '{source_comp_id}' ({source_zone}) to '{target_comp_id}' ({target_zone}).",
    }

def verify_logic_gate_consistency(node_type: str, parent_id: str | None, children_nodes: list[dict]) -> dict[str, Any]:
    """Verifies that logical gates (AND/OR) in attack trees conform to structural rules."""
    if node_type in ("AND_GATE", "OR_GATE") and not children_nodes:
        return {"valid": False, "error": f"Logic gate '{node_type}' must have at least one child requirement/exploit path."}
    
    if node_type == "ROOT" and parent_id is not None:
        return {"valid": False, "error": "Root attack tree node cannot have a parent node."}

    return {"valid": True}