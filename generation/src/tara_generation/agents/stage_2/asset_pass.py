"""Generate and validate high-level threat scenarios for one consolidated asset."""

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from jsonpointer import EndOfList, resolve_pointer
from langchain.agents import create_agent
from langchain.agents.structured_output import ToolStrategy
from langchain_core.language_models import BaseChatModel
from pydantic import BaseModel, Field

from tara_generation.agents.stage_1.middleware import log_model_decision, log_tool_result
from tara_generation.tools.item_definition import matching_field_paths
from tara_generation.agents.stage_2.tools import build_stage2_tools
from tara_generation.inventory_schema import ArchitectureCitation, NonblankText
from tara_generation.tools.item_definition import inspect_item_element, parse_item_definition


class DamageLink(BaseModel):
    pointer: str
    rationale: NonblankText


class ThreatScenario(BaseModel):
    description: NonblankText
    requirement_ids: list[NonblankText] = Field(min_length=1)
    evidence: list[ArchitectureCitation] = Field(min_length=1)
    damage_links: list[DamageLink]
    assumptions: list[NonblankText]


class AssetScenarios(BaseModel):
    scenarios: list[ThreatScenario]


TASK = (
    "Identify plausible high-level threat events affecting this asset and its supplied property claims. "
    "Describe the event and consequence at the functional level. Omit attack procedures. "
    "Use the supplied source_candidate_id values as requirement_ids. Inspect the item as needed. "
    "Cite architecture fields by element ID and JSON Pointer. Link each supported damage scenario "
    "by its supplied pointer and explain the connection. Use an empty damage list for an unsupported "
    "link and state relevant uncertainties. Return an empty scenario list if none is supported."
)


def run_asset_pass(model: BaseChatModel, item_path: Path, database: Path, asset_id: str,
                   *, mitre_db: Path | None = None, iso_db: Path | None = None, previous_error: str | None = None) -> int:
    """Generates one asset's scenarios and commits the validated pass atomically.

    Returns:
        The number of saved scenarios, including zero for a completed empty pass.
    """
    raw = item_path.read_bytes()
    item = parse_item_definition(raw)

    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=rw", uri=True)) as db:
        
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        inputs = db.execute("SELECT input_sha256 FROM run_inputs").fetchone()
        
        if not inputs or inputs["input_sha256"] != hashlib.sha256(raw).hexdigest():
            raise ValueError("Database does not match the supplied item.")
        
        asset = db.execute("SELECT * FROM assets WHERE asset_id = ?", (asset_id,)).fetchone()
        
        
        if asset is None:
            raise ValueError(f"Unknown asset: {asset_id}")
        if db.execute("SELECT 1 FROM scenario_passes WHERE asset_id = ?", (asset_id,)).fetchone():
            raise ValueError(f"Asset already completed: {asset_id}")
        claims = {}
        
        for row in db.execute("SELECT * FROM asset_requirements WHERE asset_id = ?", (asset_id,)):
            cid = row["source_candidate_id"]
            evidence = db.execute(
                "SELECT element_id, pointer FROM requirement_evidence WHERE source_candidate_id = ? ORDER BY position",
                (cid,),
            )
            claims[cid] = {**dict(row), "evidence": [dict(e) for e in evidence]}


        damages = {r["pointer"]: dict(r) for r in db.execute("SELECT * FROM source_damage_scenarios")}
        tools = build_stage2_tools(item, mitre_db=mitre_db, iso_db=iso_db)
        agent = create_agent(model, system_prompt=TASK, tools=tools, response_format=ToolStrategy(AssetScenarios),
                             middleware=[log_model_decision, log_tool_result])
        
        context = {"asset": dict(asset), "claims": list(claims.values()), "damage_scenarios": list(damages.values())}
        if previous_error and "Invalid evidence pointer: " in previous_error:
            pointer = previous_error.partition("Invalid evidence pointer: ")[2]
            # Suggest existing fields only in the same architecture record.
            fields = pointer.split("/")
            if len(fields) >= 4 and fields[1] in item and fields[2].isdecimal():
                root = "/".join(fields[:3])
                record = resolve_pointer(item, root, default=None)
                if isinstance(record, dict):
                    context["citation_correction"] = {
                        "rejected": pointer,
                        "matching_fields": matching_field_paths(record, root, fields[-1]),
                        "instruction": "Inspect the record and cite a supported field or drop the claim.",
                    }
        result = agent.invoke({"messages": [{"role": "user", "content": json.dumps(context)}]},
                              config={"recursion_limit": 30})
        answer = result.get("structured_response")
        
        if not isinstance(answer, AssetScenarios):
            raise ValueError("Expected a structured scenario response.")

        with db:
            db.execute("INSERT INTO scenario_passes VALUES (?)", (asset_id,))
            for index, scenario in enumerate(answer.scenarios, 1):
                
                if not set(scenario.requirement_ids).issubset(claims):
                    raise ValueError("Scenario references a requirement outside the assigned asset.")
                
                for citation in scenario.evidence:
                    root = inspect_item_element(item, citation.element_id)["pointer"]
                    if citation.pointer != root and not citation.pointer.startswith(root + "/"):
                        raise ValueError(f"Evidence outside {citation.element_id}: {citation.pointer}")
                    missing = object()
                    value = resolve_pointer(item, citation.pointer, default=missing)
                    if value is missing or isinstance(value, EndOfList):
                        raise ValueError(f"Invalid evidence pointer: {citation.pointer}")
                
                scenario_id = f"{asset_id}:scenario:{index}"
                
                db.execute("INSERT INTO threat_scenarios VALUES (?, ?, ?, ?, ?)", (
                    scenario_id, asset_id, scenario.description, json.dumps(scenario.assumptions),
                    json.dumps([c.model_dump() for c in scenario.evidence]),
                ))
                
                db.executemany("INSERT INTO scenario_requirements VALUES (?, ?)",
                               [(scenario_id, cid) for cid in scenario.requirement_ids])
                
                for link in scenario.damage_links:
                    if link.pointer not in damages:
                        raise ValueError(f"Unknown damage scenario: {link.pointer}")
                    db.execute("INSERT INTO scenario_damage VALUES (?, ?, ?)",
                               (scenario_id, link.pointer, link.rationale))
        
        return len(answer.scenarios)
