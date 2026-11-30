"""Import the Stage 1 files into a fresh per-run SQLite database."""

import argparse
import hashlib
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from jsonpointer import EndOfList, resolve_pointer

from tara_generation.inventory_schema import ConsolidatedInventory
from tara_generation.tools.item_definition import inspect_item_element, parse_item_definition


SCHEMA = """
CREATE TABLE run_inputs (
    item_id TEXT PRIMARY KEY,
    input_sha256 TEXT NOT NULL,
    consolidated_inventory_sha256 TEXT NOT NULL,
    candidate_inventory_sha256 TEXT NOT NULL,
    review_status TEXT NOT NULL
);
CREATE TABLE assets (asset_id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE asset_requirements (
    source_candidate_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    function_id TEXT NOT NULL,
    security_property TEXT NOT NULL,
    rationale TEXT NOT NULL
);
CREATE TABLE requirement_evidence (
    source_candidate_id TEXT NOT NULL REFERENCES asset_requirements(source_candidate_id),
    position INTEGER NOT NULL,
    element_id TEXT NOT NULL,
    pointer TEXT NOT NULL,
    PRIMARY KEY (source_candidate_id, position)
);
CREATE TABLE source_damage_scenarios (
    damage_id TEXT NOT NULL,
    source_asset_id TEXT NOT NULL,
    description TEXT NOT NULL,
    pointer TEXT NOT NULL UNIQUE,
    PRIMARY KEY (source_asset_id, damage_id)
);
CREATE TABLE scenario_passes (asset_id TEXT PRIMARY KEY REFERENCES assets(asset_id));
CREATE TABLE threat_scenarios (
    threat_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES scenario_passes(asset_id),
    description TEXT NOT NULL,
    assumptions_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);
CREATE TABLE scenario_requirements (
    threat_id TEXT NOT NULL REFERENCES threat_scenarios(threat_id),
    source_candidate_id TEXT NOT NULL REFERENCES asset_requirements(source_candidate_id),
    PRIMARY KEY (threat_id, source_candidate_id)
);
CREATE TABLE scenario_damage (
    threat_id TEXT NOT NULL REFERENCES threat_scenarios(threat_id),
    pointer TEXT NOT NULL REFERENCES source_damage_scenarios(pointer),
    rationale TEXT NOT NULL,
    PRIMARY KEY (threat_id, pointer)
);
"""


def prepare_database(item_path: Path, inventory_path: Path, output: Path) -> None:
    """Imports an inventory after verifying its item, function and evidence references.

    Args:
        item_path: The exact item definition reviewed for Stage 1.
        inventory_path: The consolidated Stage 1 output.
        output: A new SQLite path in an existing directory.
    """
    item_bytes = item_path.read_bytes()
    item = parse_item_definition(item_bytes)
    data = inventory_path.read_bytes()
    inventory = ConsolidatedInventory.model_validate_json(data)
    definition = item["item_definition"]
    
    if (inventory.item_id != definition["item_id"] or
            inventory.input_sha256 != hashlib.sha256(item_bytes).hexdigest()):
        raise ValueError("Inventory item ID or SHA-256 does not match the item definition.")
    
    functions = {fn["function_id"] for fn in definition["functions"]}

    # Publish only after the transaction commits and the connection closes.
    with TemporaryDirectory(dir=output.parent) as directory:
        
        staged = Path(directory) / "run.db"
        
        with closing(sqlite3.connect(staged)) as conn, conn:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.executescript(SCHEMA)
            conn.execute("INSERT INTO run_inputs VALUES (?, ?, ?, ?, ?)", (
                inventory.item_id, inventory.input_sha256, hashlib.sha256(data).hexdigest(),
                inventory.candidate_inventory_sha256, inventory.review_status,
            ))

            for asset_index, source in enumerate(item.get("assets", [])):
                for index, scenario in enumerate(source.get("damage_scenarios", [])):
                    conn.execute("INSERT INTO source_damage_scenarios VALUES (?, ?, ?, ?)", (
                        scenario["damage_id"], source["asset_id"], scenario["description"],
                        f"/assets/{asset_index}/damage_scenarios/{index}",
                    ))

            for asset in inventory.assets:
                conn.execute("INSERT INTO assets VALUES (?, ?)", (asset.asset_id, asset.name))
                
                for req in asset.requirements:
                    if req.function_id not in functions:
                        raise ValueError(f"Unknown function {req.function_id} in {req.source_candidate_id}")
                    conn.execute("INSERT INTO asset_requirements VALUES (?, ?, ?, ?, ?)", (
                        req.source_candidate_id, asset.asset_id, req.function_id,
                        req.security_property, req.rationale,
                    ))

                    for position, citation in enumerate(req.evidence):
                        root = inspect_item_element(item, citation.element_id)["pointer"]
                        
                        if citation.pointer != root and not citation.pointer.startswith(root + "/"):
                            raise ValueError(f"Citation outside {citation.element_id}: {citation.pointer}")
                        missing = object()
                        value = resolve_pointer(item, citation.pointer, default=missing)
                        
                        if value is missing or isinstance(value, EndOfList):
                            raise ValueError(f"Unknown evidence pointer: {citation.pointer}")
                        conn.execute("INSERT INTO requirement_evidence VALUES (?, ?, ?, ?)", (
                            req.source_candidate_id, position, citation.element_id, citation.pointer,
                        ))
        
        os.link(staged, output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        prepare_database(args.item, args.inventory, args.output)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Stage 2 preparation failed: {error}\n")
    print(f"Prepared {args.output}")


if __name__ == "__main__":
    main()
