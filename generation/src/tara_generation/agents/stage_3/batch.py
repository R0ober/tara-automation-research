"""Generate ISO/SAE 21434 attack trees for all threat scenarios and export the run."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from tara_generation.agents.stage_3.agent import create_agent_model
from tara_generation.agents.stage_3.asset_pass import run_tree_pass
from tara_generation.agents.stage_3.prepare import prepare_database


def _build_nested_tree(rows: list[sqlite3.Row]) -> dict[str, Any] | None:
    """Reconstructs a hierarchical JSON tree from flat attack_tree_nodes rows."""
    if not rows:
        return None

    nodes_by_id: dict[str, dict[str, Any]] = {}
    root_node: dict[str, Any] | None = None

    for row in rows:
        node = {
            "node_id": row["node_id"],
            "node_type": row["node_type"],
            "sequence_order": row["sequence_order"],
            "description": row["description"],
            "component_id": row["component_id"],
            "entry_point": row["entry_point"],
            "evidence_pointer": row["evidence_pointer"],
            "children": [],
        }
        if row["feasibility_rating"] is not None:
            node["feasibility"] = {
                "rating": row["feasibility_rating"],
                "rationale": row["feasibility_rationale"],
            }
        nodes_by_id[row["node_id"]] = node

    for row in rows:
        node = nodes_by_id[row["node_id"]]
        parent_id = row["parent_node_id"]
        if parent_id is None:
            root_node = node
        elif parent_id in nodes_by_id:
            nodes_by_id[parent_id]["children"].append(node)

    return root_node


def export_results(db: sqlite3.Connection, output: Path) -> None:
    """Exports committed attack trees and pass statuses atomically to JSON."""
    payload = dict(db.execute("SELECT * FROM run_inputs").fetchone())
    payload["threat_scenarios"] = []

    for row in db.execute("""
        SELECT t.threat_id, t.asset_id, t.description,
               COALESCE(p.status, 'pending') AS status,
               p.error
        FROM threat_scenarios t
        LEFT JOIN attack_tree_passes p USING(threat_id)
        ORDER BY t.threat_id
    """):
        scenario = dict(row)
        node_rows = db.execute("""
            SELECT n.*, f.feasibility_rating, f.rationale AS feasibility_rationale
            FROM attack_tree_nodes n
            LEFT JOIN node_feasibility f USING(node_id)
            WHERE n.threat_id = ?
            ORDER BY n.sequence_order, n.node_id
        """, (row["threat_id"],)).fetchall()

        scenario["attack_tree"] = _build_nested_tree(node_rows)
        payload["threat_scenarios"].append(scenario)

    staged = output.with_suffix(".json.part")
    staged.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    staged.replace(output)


def run_batch(model, item: Path, stage2_db: Path, output: Path) -> bool:
    """Checkpoints each threat scenario and returns whether all attack trees completed."""
    output.mkdir(parents=True, exist_ok=True)
    database = output / "attack_trees.db"
    prepare_database(item, stage2_db, database)

    with closing(sqlite3.connect(database)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")

        threat_ids = [r[0] for r in db.execute("SELECT threat_id FROM threat_scenarios ORDER BY threat_id")]
        report = output / "attack-trees.json"
        export_results(db, report)

        for threat_id in threat_ids:
            print(f"Processing {threat_id}", flush=True)
            try:
                count = run_tree_pass(model, item, database, threat_id)
            except Exception as error:
                message = f"{type(error).__name__}: {error}"
                with db:
                    db.execute(
                        "INSERT OR REPLACE INTO attack_tree_passes (threat_id, status, error) VALUES (?, 'failed', ?)",
                        (threat_id, message),
                    )
                print(f"Failed {threat_id}: {message}", flush=True)
            else:
                print(f"Completed {threat_id}: {count} nodes", flush=True)
            export_results(db, report)

        completed_count = db.execute(
            "SELECT COUNT(*) FROM attack_tree_passes WHERE status = 'completed'"
        ).fetchone()[0]
        return completed_count == len(threat_ids)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--stage2-db", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    model, _ = create_agent_model()
    if not run_batch(model, args.item, args.stage2_db, args.output_dir):
        parser.exit(1, "Some threat scenarios failed. See attack-trees.json.\n")


if __name__ == "__main__":
    main()