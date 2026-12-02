"""Import Stage 2 threat scenarios into a fresh per-run SQLite database for Stage 3 Attack Tree generation."""

import argparse
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from tara_generation.tools.item_definition import parse_item_definition


SCHEMA = """
CREATE TABLE run_inputs (
    item_id TEXT PRIMARY KEY,
    input_sha256 TEXT NOT NULL,
    stage2_db_sha256 TEXT NOT NULL
);

CREATE TABLE threat_scenarios (
    threat_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE attack_tree_passes (
    threat_id TEXT PRIMARY KEY REFERENCES threat_scenarios(threat_id),
    status TEXT NOT NULL CHECK(status IN ('completed', 'failed')),
    error TEXT
);

CREATE TABLE attack_tree_nodes (
    node_id TEXT NOT NULL,
    threat_id TEXT NOT NULL REFERENCES threat_scenarios(threat_id) ON DELETE CASCADE,
    parent_node_id TEXT,
    node_type TEXT NOT NULL CHECK(node_type IN ('ROOT', 'OR_GATE', 'AND_GATE', 'LEAF_EXPLOIT')),
    sequence_order INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL,
    component_id TEXT,
    entry_point TEXT,
    evidence_pointer TEXT,
    PRIMARY KEY (threat_id, node_id),
    FOREIGN KEY (threat_id, parent_node_id) REFERENCES attack_tree_nodes(threat_id, node_id) ON DELETE CASCADE
);

CREATE TABLE node_feasibility (
    threat_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    feasibility_rating TEXT NOT NULL CHECK(feasibility_rating IN ('High', 'Medium', 'Low', 'Very low')),
    rationale TEXT NOT NULL,
    PRIMARY KEY (threat_id, node_id),
    FOREIGN KEY (threat_id, node_id) REFERENCES attack_tree_nodes(threat_id, node_id) ON DELETE CASCADE
);
"""


def prepare_database(item_path: Path, stage2_db_path: Path, output: Path) -> None:
    """Initializes a Stage 3 SQLite database by verifying and importing Stage 2 threat scenarios.

    Args:
        item_path: Path to the item-definition.json file.
        stage2_db_path: Path to the completed Stage 2 SQLite database (scenarios.db).
        output: Path where the new Stage 3 SQLite database will be created.
    """
    item_bytes = item_path.read_bytes()
    item = parse_item_definition(item_bytes)
    item_sha256 = hashlib.sha256(item_bytes).hexdigest()
    expected_item_id = item["item_definition"]["item_id"]

    stage2_bytes = stage2_db_path.read_bytes()
    stage2_sha256 = hashlib.sha256(stage2_bytes).hexdigest()

    # Read and validate Stage 2 database contents
    with closing(sqlite3.connect(stage2_db_path.resolve().as_uri() + "?mode=ro", uri=True)) as s2_conn:
        s2_conn.row_factory = sqlite3.Row
        run_info = s2_conn.execute("SELECT item_id, input_sha256 FROM run_inputs").fetchone()
        if not run_info or run_info["item_id"] != expected_item_id or run_info["input_sha256"] != item_sha256:
            raise ValueError("Stage 2 database item_id or SHA-256 does not match the supplied item definition.")

        scenarios = s2_conn.execute(
            "SELECT threat_id, asset_id, description FROM threat_scenarios ORDER BY threat_id"
        ).fetchall()

        if not scenarios:
            raise ValueError("No threat scenarios found in the Stage 2 database to analyze.")

    # Publish atomically using a temporary directory
    with TemporaryDirectory(dir=output.parent) as directory:
        staged = Path(directory) / "stage3_run.db"

        with closing(sqlite3.connect(staged)) as conn, conn:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.executescript(SCHEMA)

            conn.execute(
                "INSERT INTO run_inputs (item_id, input_sha256, stage2_db_sha256) VALUES (?, ?, ?)",
                (expected_item_id, item_sha256, stage2_sha256),
            )

            conn.executemany(
                """
                INSERT INTO threat_scenarios (threat_id, asset_id, description)
                VALUES (?, ?, ?)
                """,
                [
                    (
                        row["threat_id"],
                        row["asset_id"],
                        row["description"],
                    )
                    for row in scenarios
                ],
            )

        os.link(staged, output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path, help="Path to item-definition.json")
    parser.add_argument("--stage2-db", required=True, type=Path, help="Completed Stage 2 scenarios.db")
    parser.add_argument("--output", required=True, type=Path, help="Output path for Stage 3 attack_trees.db")
    args = parser.parse_args()

    try:
        prepare_database(args.item, args.stage2_db, args.output)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Stage 3 preparation failed: {error}\n")
    print(f"Prepared Stage 3 database at {args.output}")


if __name__ == "__main__":
    main()