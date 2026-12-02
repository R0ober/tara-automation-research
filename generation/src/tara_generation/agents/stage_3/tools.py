
"""LangChain tools for threat scenario identification."""

from pathlib import Path

from langchain_core.tools import BaseTool, tool

from tara_generation.agents.stage_1.tools import build_stage1_tools
from tara_generation.tools.path_validator import verify_attack_tree_node, verify_trust_zone_traversal  
from tara_generation.tools.item_definition import JsonObject

def build_stage3_validation_tools(item_definition: dict):
    """Adds deterministic structural validation tools to the Stage 3 agent pipeline."""

    # Include Stage 1 architecture inspection tools
    tools = build_stage1_tools(item_definition)

    @tool
    def validate_attack_node(component_id: str, entry_point: str) -> dict:
        """Deterministically checks if a component supports the specified interface/entry point 
        according to the item definition. Use this before proposing an attack step.
        """
        return verify_attack_tree_node(item_definition, component_id, entry_point)

    tools.append(validate_attack_node)

    @tool
    def validate_trust_zone_path(source_component_id: str, target_component_id: str) -> dict:
        """Verifies if a communication path or traversal between two components is valid 
        based on system connections and trust zones.
        """
        return verify_trust_zone_traversal(item_definition, source_component_id, target_component_id)

    tools.append(validate_trust_zone_path)

    return tools