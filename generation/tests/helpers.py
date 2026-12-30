"""Shared test helpers: paths to the example items, and a scripted fake model."""

import hashlib
import json
from pathlib import Path

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

REPO_ROOT = Path(__file__).resolve().parents[2]
ARCHITECTURE = REPO_ROOT / "shared" / "architecture"
BBW_ITEM = ARCHITECTURE / "bbw" / "item-definition.json"
OTA_ITEM = ARCHITECTURE / "ota-adas" / "item-definition.json"


class ScriptedModel(GenericFakeChatModel):
    """A fake chat model that replies with a fixed list of messages, in order.

    Pass ``messages=iter([...])``. Each model call returns the next message.
    Tools are accepted and ignored, because the script already decides which
    tool calls the "model" makes.
    """

    def bind_tools(self, tools, **kwargs):
        return self


def write_stage2_inputs(folder: Path, asset_names=("A", "B")) -> tuple[Path, Path]:
    """Writes a tiny item and a matching consolidated inventory for Stage 2 tests.

    The item has one function F and one damage scenario. Each asset has one
    requirement "<name>-claim" that cites function F.

    Returns:
        ``(item_path, inventory_path)``.
    """
    item = folder / "item.json"
    item.write_text(
        json.dumps(
            {
                "item_definition": {"item_id": "I", "functions": [{"function_id": "F", "name": "Brake"}]},
                "assets": [{"asset_id": "SRC", "damage_scenarios": [{"damage_id": "DS-1", "description": "Crash"}]}],
            }
        )
    )
    assets = [
        {
            "asset_id": name,
            "name": name,
            "requirements": [
                {
                    "source_candidate_id": f"{name}-claim",
                    "function_id": "F",
                    "security_property": "integrity",
                    "rationale": "Needed by F",
                    "evidence": [{"element_id": "F", "pointer": "/item_definition/functions/0"}],
                }
            ],
        }
        for name in asset_names
    ]
    inventory = folder / "inventory.json"
    inventory.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "review_status": "unreviewed",
                "item_id": "I",
                "input_sha256": hashlib.sha256(item.read_bytes()).hexdigest(),
                "candidate_inventory_sha256": "0" * 64,
                "assets": assets,
            }
        )
    )
    return item, inventory


def tool_call(name: str, call_id: str = "call", **args) -> AIMessage:
    """A model reply that calls one tool. Answers are tool calls too, named
    after the answer schema (for example ``FunctionCandidates``)."""
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": call_id}])


def tree_node(node_id: str, node_type: str, parent: str | None = None, **fields) -> dict:
    """An attack tree node as the model must send it: every field present, empty ones null."""
    return {
        "node_id": node_id,
        "parent_node_id": parent,
        "node_type": node_type,
        "sequence_order": 0,
        "description": f"Step {node_id}",
        "component_id": None,
        "entry_point": None,
        "evidence": None,
        "feasibility": None,
        "assumptions": [],
        **fields,
    }
