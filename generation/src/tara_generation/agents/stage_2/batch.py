"""Generate high-level scenarios for a consolidated inventory and export the run."""

import argparse
import hashlib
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
        asset["attempts"] = [dict(r) for r in db.execute("""
            SELECT attempt, outcome, error FROM scenario_attempts
            WHERE asset_id=? ORDER BY attempt
        """, (row["asset_id"],))]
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


def copy_checkpoint(source: Path, destination: Path, item: Path, inventory: Path) -> None:
    """Copies a matching run before recovery so the original remains reproducible."""
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as src:
        hashes = src.execute("SELECT input_sha256, consolidated_inventory_sha256 FROM run_inputs").fetchone()
        if hashes != (hashlib.sha256(item.read_bytes()).hexdigest(), hashlib.sha256(inventory.read_bytes()).hexdigest()):
            raise ValueError("Checkpoint does not match the item and consolidated inventory.")
        destination.touch(exist_ok=False)
        try:
            with closing(sqlite3.connect(destination)) as dst:
                src.backup(dst)
        except Exception:
            destination.unlink()
            raise


def initialize_history(db: sqlite3.Connection) -> None:
    """Imports legacy outcomes and reconciles attempts interrupted during a pass."""
    db.executescript("""
        CREATE TABLE IF NOT EXISTS scenario_failures (
            asset_id TEXT PRIMARY KEY REFERENCES assets(asset_id), error TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scenario_attempts (
            asset_id TEXT NOT NULL REFERENCES assets(asset_id), attempt INTEGER NOT NULL,
            outcome TEXT NOT NULL, error TEXT, PRIMARY KEY (asset_id, attempt)
        );
        INSERT OR IGNORE INTO scenario_attempts
            SELECT asset_id, 1, 'completed', NULL FROM scenario_passes;
        INSERT OR IGNORE INTO scenario_attempts
            SELECT asset_id, 1, 'failed', error FROM scenario_failures;
        UPDATE scenario_attempts SET outcome='completed'
            WHERE outcome='running' AND asset_id IN (SELECT asset_id FROM scenario_passes);
        UPDATE scenario_attempts SET outcome='interrupted', error='Interrupted before commit'
            WHERE outcome='running';
        DELETE FROM scenario_failures WHERE asset_id IN (SELECT asset_id FROM scenario_passes);
    """)


def run_batch(model, item: Path, inventory: Path, output: Path, mitre_db: Path,
              *, resume_from: Path | None = None) -> bool:
    """Runs one attempt per unfinished asset and preserves previously committed passes."""
    database = output / "scenarios.db"
    if resume_from is None:
        prepare_database(item, inventory, database)
    else:
        copy_checkpoint(resume_from, database, item, inventory)
    with closing(sqlite3.connect(database)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        initialize_history(db)
        remaining = db.execute("""
            SELECT a.asset_id, f.error FROM assets a LEFT JOIN scenario_failures f USING(asset_id)
            WHERE a.asset_id NOT IN (SELECT asset_id FROM scenario_passes) ORDER BY a.asset_id
        """).fetchall()
        report = output / "threat-scenarios.json"
        export_results(db, report)
        for asset_id, previous_error in remaining:
            with db:
                attempt = db.execute("""
                    SELECT COALESCE(MAX(attempt), 0) + 1 FROM scenario_attempts WHERE asset_id=?
                """, (asset_id,)).fetchone()[0]
                db.execute("INSERT INTO scenario_attempts VALUES (?, ?, 'running', NULL)", (asset_id, attempt))
            print(f"Processing {asset_id}, attempt {attempt}", flush=True)
            try:
                count = run_asset_pass(model, item, database, asset_id, mitre_db=mitre_db, previous_error=previous_error)
            except Exception as error:
                message = f"{type(error).__name__}: {error}"
                with db:
                    db.execute("INSERT OR REPLACE INTO scenario_failures VALUES (?, ?)", (asset_id, message))
                    db.execute("UPDATE scenario_attempts SET outcome='failed', error=? WHERE asset_id=? AND attempt=?",
                               (message, asset_id, attempt))
                print(f"Failed {asset_id}: {message}", flush=True)
            else:
                with db:
                    db.execute("DELETE FROM scenario_failures WHERE asset_id=?", (asset_id,))
                    db.execute("UPDATE scenario_attempts SET outcome='completed' WHERE asset_id=? AND attempt=?",
                               (asset_id, attempt))
                print(f"Completed {asset_id}: {count} scenarios", flush=True)
            export_results(db, report)
        return not db.execute("SELECT asset_id FROM assets EXCEPT SELECT asset_id FROM scenario_passes").fetchone()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mitre-db", type=Path, required=True)
    parser.add_argument("--resume-from", type=Path, help="Previous Stage 2 checkpoint to copy.")
    args = parser.parse_args()
    model, _ = create_agent_model()
    if not run_batch(model, args.item, args.inventory, args.output_dir, args.mitre_db, resume_from=args.resume_from):
        parser.exit(1, "Some assets failed. See threat-scenarios.json.\n")


if __name__ == "__main__":
    main()
