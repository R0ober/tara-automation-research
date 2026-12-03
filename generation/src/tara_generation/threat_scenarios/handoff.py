"""Prepare the Stage 2 results for the next stage."""

import argparse
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .. import errors


def verify_completed_run(item_path: Path, database: Path, inventory_sha256: str) -> Path:
    """Checks the inputs and completed passes in a read-only transaction."""
    data = item_path.read_bytes()
    document = json.loads(data.decode("utf-8"))
    definition = document.get("item_definition") if isinstance(document, dict) else None
    item_id = definition.get("item_id") if isinstance(definition, dict) else None
    if not isinstance(item_id, str) or not item_id.strip():
        raise errors.InvalidInputError("Expected a non-empty item_definition.item_id.")

    uri = database.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("BEGIN")
        inputs = db.execute("SELECT item_id, input_sha256, consolidated_inventory_sha256 FROM run_inputs").fetchall()
        if len(inputs) != 1 or inputs[0][:2] != (item_id, hashlib.sha256(data).hexdigest()):
            raise errors.InvalidInputError("Stage 2 item ID or SHA-256 does not match the reviewed item.")
        if inputs[0][2] != inventory_sha256:
            raise errors.InvalidInputError("Stage 2 database does not match the consolidated inventory.")
        if db.execute("SELECT asset_id FROM assets EXCEPT SELECT asset_id FROM scenario_passes").fetchone():
            raise errors.InvalidInputError("Stage 2 has unfinished assets.")
        if not db.execute("SELECT 1 FROM threat_scenarios LIMIT 1").fetchone():
            raise errors.InvalidInputError("Stage 2 has no threat scenarios.")
    return database


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--stage2-db", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path)
    args = parser.parse_args()
    try:
        verify_completed_run(args.item, args.stage2_db, hashlib.sha256(args.inventory.read_bytes()).hexdigest())
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Stage 2 handoff failed: {error}\n")
    print(f"Verified {args.stage2_db}")


if __name__ == "__main__":
    main()
