"""Runs the launcher's pipeline with Minerva replaced by a fake.

The fake "cluster" writes plausible outputs for each job, so these tests
check the order of jobs, the files uploaded, the downloads, and the checks
between jobs, without SSH or Slurm.
"""

import hashlib
import json
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from generation.launcher import minerva, pipeline
from tara_generation.threat_scenarios import scenario_store

ITEM = json.dumps({"item_definition": {"item_id": "I", "functions": [{"function_id": "F1"}]}}).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeMinerva:
    """Stands in for minerva.submit_job, wait_for_job and scp_download."""

    def __init__(self, folder: Path, final_states: dict[str, str] | None = None):
        self.folder = folder
        self.final_states = final_states or {}
        self.submitted: list[tuple[str, list[str]]] = []
        self.states: dict[str, str] = {}

    def submit_job(self, job, sources, verbose):
        job_id = str(len(self.submitted) + 1)
        self.submitted.append((job.operation, [source.name for source in sources]))
        output = self.folder / job_id / "output"
        output.mkdir(parents=True)
        inputs = {source.name: source.read_bytes() for source in sources}
        for name, content in self.outputs_for(job.operation, inputs).items():
            (output / name).write_bytes(content)
        self.states[job_id] = self.final_states.get(job.operation, "COMPLETED")
        return minerva.RemoteRun(dir=str(self.folder / job_id), job_id=job_id)

    def wait_for_job(self, job_id):
        return self.states[job_id]

    def scp_download(self, remote_file, local_target, *, check=True):
        shutil.copyfile(remote_file, local_target)
        return True

    def outputs_for(self, operation, inputs):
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
        db_path = self.folder / "result.db"
        with closing(sqlite3.connect(db_path)) as db, db:
            db.executescript(scenario_store.SCHEMA)
            db.execute("INSERT INTO run_inputs VALUES (?, ?, ?, ?, ?)", (
                "I", sha256(inputs["item-definition.json"]), sha256(inputs["consolidated-inventory.json"]),
                "0" * 64, "unreviewed",
            ))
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


@pytest.fixture
def fake(tmp_path):
    image = tmp_path / "client.sif"
    image.write_bytes(b"image")
    catalog = tmp_path / "mitre_attack.db"
    catalog.write_bytes(b"catalog")

    def start(**final_states):
        cluster = FakeMinerva(tmp_path / "remote", final_states)
        patches = [
            patch.object(minerva, "IMAGE", image),
            patch.object(pipeline, "MITRE_CATALOG", catalog),
            patch.object(minerva, "submit_job", cluster.submit_job),
            patch.object(minerva, "wait_for_job", cluster.wait_for_job),
            patch.object(minerva, "scp_download", cluster.scp_download),
        ]
        for active in patches:
            active.start()
        return cluster

    yield start
    patch.stopall()


def test_runs_the_three_jobs_in_order_with_the_right_inputs(fake, tmp_path, capsys):
    cluster = fake()
    run_dir = pipeline.run_pipeline(ITEM, tmp_path / "runs")

    assert cluster.submitted == [
        ("inventory", ["item-definition.json"]),
        ("consolidate", ["asset-candidates.json"]),
        ("scenarios", ["item-definition.json", "consolidated-inventory.json", "mitre_attack.db"]),
    ]
    assert (run_dir / "item-definition.json").read_bytes() == ITEM
    (stage2,) = run_dir.glob("stage2-*")
    assert (stage2 / "threat-scenarios.json").is_file()
    database = stage2 / "scenarios.db"
    assert f"Stage 3 input  {database}" in capsys.readouterr().out
    assert pipeline.run_scenarios(run_dir, resume_from=database) == stage2
    assert f"Stage 3 input  {database}" in capsys.readouterr().out
    assert not (stage2 / "stage3-input.db").exists()
    assert len(cluster.submitted) == 3


def test_a_failed_inventory_job_keeps_the_partial_file(fake, tmp_path, capsys):
    fake(inventory="FAILED")
    with pytest.raises(RuntimeError, match="ended in FAILED"):
        pipeline.run_pipeline(ITEM, tmp_path / "runs")
    (run_dir,) = (tmp_path / "runs").glob("stage1-*")
    assert (run_dir / "asset-candidates.partial.json").is_file()
    assert not (run_dir / "asset-candidates.json").exists()


def test_a_failed_scenarios_job_still_downloads_the_checkpoint(fake, tmp_path, capsys):
    fake(scenarios="TIMEOUT")
    with pytest.raises(RuntimeError, match="Stage 2 ended in TIMEOUT"):
        pipeline.run_pipeline(ITEM, tmp_path / "runs")
    (stage2,) = (tmp_path / "runs").glob("stage1-*/stage2-*")
    with closing(sqlite3.connect((stage2 / "scenarios.db").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("SELECT count(*) FROM scenario_passes").fetchone() == (0,)
    assert not (stage2 / "stage3-input.db").exists()
