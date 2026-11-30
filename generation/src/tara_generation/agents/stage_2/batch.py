"""Generate high-level scenarios for a consolidated inventory and export the run."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from tara_generation.agents.stage_2.agent import create_agent_model
from tara_generation.agents.stage_2.asset_pass import run_asset_pass
from tara_generation.agents.stage_2.prepare import prepare_database


def export_results(db: sqlite3.Connection, output: Path) -> None:
    """Exports committed scenarios, source links, and the status of each asset."""
    payload = dict(db.execute("SELECT * FROM run_inputs").fetchone())
    payload["assets"] = []
    for row in db.execute("""
        SELECT a.*, CASE WHEN p.asset_id IS NOT NULL THEN 'completed'
                         WHEN f.asset_id IS NOT NULL THEN 'failed' ELSE 'pending' END AS status,
               f.error
        FROM assets a LEFT JOIN scenario_passes p USING(asset_id)
        LEFT JOIN scenario_failures f USING(asset_id) ORDER BY a.asset_id
    """):
        asset = dict(row)
        asset["scenarios"] = []
        for record in db.execute("SELECT * FROM threat_scenarios WHERE asset_id=? ORDER BY threat_id",
                                 (row["asset_id"],)):
            scenario = dict(record)
            for key in ("assumptions", "evidence"):
                scenario[key] = json.loads(scenario.pop(key + "_json"))
            scenario["requirements"] = [dict(r) for r in db.execute("""
                SELECT source_candidate_id, function_id, security_property
                FROM scenario_requirements JOIN asset_requirements USING(source_candidate_id)
                WHERE threat_id=? ORDER BY source_candidate_id
            """, (record["threat_id"],))]
            scenario["damage_links"] = [dict(r) for r in db.execute("""
                SELECT pointer, damage_id, source_asset_id, rationale
                FROM scenario_damage JOIN source_damage_scenarios USING(pointer)
                WHERE threat_id=? ORDER BY pointer
            """, (record["threat_id"],))]
            asset["scenarios"].append(scenario)
        payload["assets"].append(asset)
    staged = output.with_suffix(".json.part")
    staged.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    staged.replace(output)


def run_batch(model, item: Path, inventory: Path, output: Path, mitre_db: Path) -> bool:
    """Checkpoints each asset and returns whether all passes completed."""
    database = output / "scenarios.db"
    prepare_database(item, inventory, database)
    with closing(sqlite3.connect(database)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("CREATE TABLE scenario_failures (asset_id TEXT PRIMARY KEY REFERENCES assets(asset_id), error TEXT NOT NULL)")
        asset_ids = [r[0] for r in db.execute("SELECT asset_id FROM assets ORDER BY asset_id")]
        report = output / "threat-scenarios.json"
        export_results(db, report)
        for asset_id in asset_ids:
            print(f"Processing {asset_id}", flush=True)
            try:
                count = run_asset_pass(model, item, database, asset_id, mitre_db=mitre_db)
            except Exception as error:
                message = f"{type(error).__name__}: {error}"
                with db:
                    db.execute("INSERT INTO scenario_failures VALUES (?, ?)", (asset_id, message))
                print(f"Failed {asset_id}: {message}", flush=True)
            else:
                print(f"Completed {asset_id}: {count} scenarios", flush=True)
            export_results(db, report)
        return db.execute("SELECT COUNT(*) FROM scenario_passes").fetchone()[0] == len(asset_ids)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mitre-db", type=Path, required=True)
    args = parser.parse_args()
    model, _ = create_agent_model()
    if not run_batch(model, args.item, args.inventory, args.output_dir, args.mitre_db):
        parser.exit(1, "Some assets failed. See threat-scenarios.json.\n")


if __name__ == "__main__":
    main()
