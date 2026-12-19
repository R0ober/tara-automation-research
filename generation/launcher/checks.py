"""Checks the launcher runs on downloaded results before it starts the next job.

Every output records the SHA-256 of the files it was made from. These checks
make sure each result belongs to this run and is complete.

This module runs on your laptop and uses only the standard library. It does
not import tara_generation, so the launcher works without that package's
dependencies. The two SQL queries below mirror ScenarioStore
(src/tara_generation/threat_scenarios/scenario_store.py).
"""

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path


def sha256_of_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_candidate_inventory(
    inventory_path: Path, payload: dict, expected_item_sha256: str, expected_function_ids: set[str]
) -> None:
    """Checks asset-candidates.json: same item, and every function completed exactly once.

    Raises:
        ValueError: Describing the first problem found.
    """
    if payload["input_sha256"] != expected_item_sha256:
        raise ValueError(f"Item hash mismatch in {inventory_path}")

    seen = set()
    for entry in payload["functions"]:
        function_id = entry["function_id"]
        if function_id in seen:
            raise ValueError(f"Duplicate function {function_id} in {inventory_path}")
        if entry["status"] != "completed":
            raise ValueError(f"Unfinished function {function_id} in {inventory_path}")
        seen.add(function_id)

    if seen != expected_function_ids:
        missing = sorted(expected_function_ids - seen)
        unexpected = sorted(seen - expected_function_ids)
        raise ValueError(f"Function mismatch in {inventory_path}. Missing {missing}, unexpected {unexpected}.")


def check_consolidated_inventory(payload: dict, expected_item_sha256: str, expected_candidates_sha256: str) -> None:
    """Checks that consolidated-inventory.json was built from this run's files."""
    if (
        payload["input_sha256"] != expected_item_sha256
        or payload["candidate_inventory_sha256"] != expected_candidates_sha256
    ):
        raise ValueError("Consolidated inventory does not match the Stage 1 inputs.")


def check_scenario_report(
    report: dict, output: Path, expected_item_sha256: str, expected_inventory_sha256: str, expected_asset_ids: list[str]
) -> None:
    """Checks threat-scenarios.json: same inputs, and every asset completed."""
    if (
        report["input_sha256"] != expected_item_sha256
        or report["consolidated_inventory_sha256"] != expected_inventory_sha256
        or sorted(asset["asset_id"] for asset in report["assets"]) != sorted(expected_asset_ids)
        or any(asset["status"] != "completed" for asset in report["assets"])
    ):
        raise ValueError(f"Incomplete or mismatched Stage 2 output in {output}")


def snapshot_checkpoint(source: Path, destination: Path, item_sha256: str, inventory_sha256: str) -> bool:
    """Copies an earlier Stage 2 database into one file, ready to upload.

    Uses SQLite's backup, so changes still in a ``-wal`` file are included.

    Returns:
        False (and copies nothing) if every asset is already completed.

    Raises:
        ValueError: If the checkpoint was built from different inputs.
    """
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as checkpoint:
        hashes = checkpoint.execute("SELECT input_sha256, consolidated_inventory_sha256 FROM run_inputs").fetchone()
        if hashes != (item_sha256, inventory_sha256):
            raise ValueError("Checkpoint does not match the selected Stage 1 run.")
        unfinished = checkpoint.execute("SELECT asset_id FROM assets EXCEPT SELECT asset_id FROM scenario_passes")
        if not unfinished.fetchone():
            return False
        with closing(sqlite3.connect(destination)) as copy:
            checkpoint.backup(copy)
    return True


def verify_completed_run(item_path: Path, database: Path, inventory_sha256: str) -> Path:
    """Checks a completed Stage 2 run without changing its database."""
    item_bytes = item_path.read_bytes()
    document = json.loads(item_bytes)
    definition = document.get("item_definition") if isinstance(document, dict) else None
    item_id = definition.get("item_id") if isinstance(definition, dict) else None
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValueError("Expected a non-empty item_definition.item_id.")

    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        connection.execute("BEGIN")
        inputs = connection.execute(
            "SELECT item_id, input_sha256, consolidated_inventory_sha256 FROM run_inputs"
        ).fetchall()
        if inputs != [(item_id, hashlib.sha256(item_bytes).hexdigest(), inventory_sha256)]:
            raise ValueError("Stage 2 database does not match the reviewed item and inventory.")
        if connection.execute("SELECT asset_id FROM assets EXCEPT SELECT asset_id FROM scenario_passes").fetchone():
            raise ValueError("Stage 2 has unfinished assets.")
        if not connection.execute("SELECT 1 FROM threat_scenarios LIMIT 1").fetchone():
            raise ValueError("Stage 2 has no threat scenarios.")
    return database
