"""A fake Minerva for launcher tests.

It stands in for minerva.submit_job, wait_for_job and scp_download. Each
"job" writes plausible outputs, so tests can check the order of jobs, the
uploaded files, the downloads and the checks between jobs, without SSH or
Slurm. It is safe to use from several threads at once.
"""

import hashlib
import json
import shutil
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

from generation.launcher import minerva
from tara_generation.threat_scenarios import scenario_store

ITEM = json.dumps({"item_definition": {"item_id": "I", "functions": [{"function_id": "F1"}]}}).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeMinerva:
    """Stands in for minerva.submit_job, wait_for_job and scp_download."""

    def __init__(self, folder: Path, final_states: dict[str, str] | None = None):
        self.folder = folder
        self.lock = threading.Lock()
        self.final_states = final_states or {}
        self.submitted: list[tuple[str, list[str]]] = []
        self.states: dict[str, str] = {}

    def submit_job(self, job, sources, verbose):
        with self.lock:
            job_id = str(len(self.submitted) + 1)
            self.submitted.append((job.operation, [source.name for source in sources]))
        output = self.folder / job_id / "output"
        output.mkdir(parents=True)
        inputs = {source.name: source.read_bytes() for source in sources}
        for name, content in self.outputs_for(job.operation, inputs, output.parent).items():
            (output / name).write_bytes(content)
        self.states[job_id] = self.final_states.get(job.operation, "COMPLETED")
        return minerva.RemoteRun(dir=str(self.folder / job_id), job_id=job_id)

    def wait_for_job(self, job_id):
        return self.states[job_id]

    def scp_download(self, remote_file, local_target, *, check=True):
        shutil.copyfile(remote_file, local_target)
        return True

    def outputs_for(self, operation, inputs, job_folder):
        if operation == "inventory":
            return {
                "asset-candidates.json": json.dumps(
                    {
                        "input_sha256": sha256(inputs["item-definition.json"]),
                        "functions": [{"function_id": "F1", "status": "completed", "candidates": []}],
                    }
                ).encode()
            }
        if operation == "consolidate":
            candidates = inputs["asset-candidates.json"]
            return {
                "consolidated-inventory.json": json.dumps(
                    {
                        "input_sha256": json.loads(candidates)["input_sha256"],
                        "candidate_inventory_sha256": sha256(candidates),
                        "assets": [{"asset_id": "I:asset:F1:1"}],
                    }
                ).encode()
            }
        if operation == "attack_paths":
            db_path = job_folder / "attack-result.db"
            db_path.write_bytes(inputs["scenarios.db"])
            with closing(sqlite3.connect(db_path)) as db, db:
                self.resumed = bool(
                    db.execute("SELECT 1 FROM sqlite_schema WHERE name='attack_tree_passes'").fetchone()
                )
                db.execute("CREATE TABLE IF NOT EXISTS attack_tree_passes (threat_id TEXT, status TEXT, error TEXT)")
                db.execute("DELETE FROM attack_tree_passes")
                db.execute("INSERT INTO attack_tree_passes VALUES ('T1', 'completed', NULL)")
                db.execute("CREATE TABLE IF NOT EXISTS attack_tree_nodes (threat_id TEXT, node_id TEXT)")
                db.execute("DELETE FROM attack_tree_nodes")
                db.execute("INSERT INTO attack_tree_nodes VALUES ('T1', 'R')")
            return {"scenarios.db": db_path.read_bytes(), "attack-trees.json": b"{}"}
        db_path = job_folder / "result.db"
        with closing(sqlite3.connect(db_path)) as db, db:
            db.executescript(scenario_store.SCHEMA)
            db.execute(
                "INSERT INTO run_inputs VALUES (?, ?, ?, ?, ?)",
                (
                    "I",
                    sha256(inputs["item-definition.json"]),
                    sha256(inputs["consolidated-inventory.json"]),
                    "0" * 64,
                    "unreviewed",
                ),
            )
            db.execute("INSERT INTO assets VALUES ('I:asset:F1:1', 'Example')")
            if self.final_states.get(operation, "COMPLETED") == "COMPLETED":
                db.execute("INSERT INTO scenario_passes VALUES ('I:asset:F1:1')")
                db.execute("INSERT INTO threat_scenarios VALUES ('T1', 'I:asset:F1:1', 'Example', '[]', '[]')")
        return {
            "scenarios.db": db_path.read_bytes(),
            "threat-scenarios.json": json.dumps(
                {
                    "input_sha256": sha256(inputs["item-definition.json"]),
                    "consolidated_inventory_sha256": sha256(inputs["consolidated-inventory.json"]),
                    "assets": [{"asset_id": "I:asset:F1:1", "status": "completed"}],
                }
            ).encode(),
        }
