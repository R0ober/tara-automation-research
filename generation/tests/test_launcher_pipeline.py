"""Runs the launcher's pipeline with Minerva replaced by a fake (see fake_minerva.py)."""

import sqlite3
from contextlib import closing
from unittest.mock import patch

import fake_minerva
import pytest

from generation.launcher import jobs, minerva, pipeline
from infrastructure.minerva import submit


def test_runs_the_three_jobs_in_order_with_the_right_inputs(fake, tmp_path, capsys):
    cluster = fake()
    run_dir = pipeline.run_pipeline(fake_minerva.ITEM, tmp_path / "runs")

    assert cluster.submitted == [
        ("inventory", ["item-definition.json"]),
        ("consolidate", ["asset-candidates.json"]),
        ("scenarios", ["item-definition.json", "consolidated-inventory.json", "mitre_attack.db"]),
        ("attack_paths", ["item-definition.json", "scenarios.db"]),
    ]
    assert (run_dir / "item-definition.json").read_bytes() == fake_minerva.ITEM
    (stage2,) = run_dir.glob("stage2-*")
    assert (stage2 / "threat-scenarios.json").is_file()
    assert (stage2 / "attack-trees.json").is_file()
    database = stage2 / "scenarios.db"
    assert f"Stage 3 input  {database}" in capsys.readouterr().out
    assert pipeline.run_scenarios(run_dir, resume_from=database) == stage2
    assert f"Stage 3 input  {database}" in capsys.readouterr().out
    assert not (stage2 / "stage3-input.db").exists()
    assert len(cluster.submitted) == 4


def test_a_failed_inventory_job_keeps_the_partial_file(fake, tmp_path, capsys):
    fake(inventory="FAILED")
    with pytest.raises(RuntimeError, match="ended in FAILED"):
        pipeline.run_pipeline(fake_minerva.ITEM, tmp_path / "runs")
    (run_dir,) = (tmp_path / "runs").glob("stage1-*")
    assert (run_dir / "asset-candidates.partial.json").is_file()
    assert not (run_dir / "asset-candidates.json").exists()


def test_a_failed_scenarios_job_still_downloads_the_checkpoint(fake, tmp_path, capsys):
    fake(scenarios="TIMEOUT")
    with pytest.raises(RuntimeError, match="Stage 2 ended in TIMEOUT"):
        pipeline.run_pipeline(fake_minerva.ITEM, tmp_path / "runs")
    (stage2,) = (tmp_path / "runs").glob("stage1-*/stage2-*")
    with closing(sqlite3.connect((stage2 / "scenarios.db").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("SELECT count(*) FROM scenario_passes").fetchone() == (0,)
    assert not (stage2 / "stage3-input.db").exists()


def test_failed_attack_paths_keep_stage2_database_and_checkpoint(fake, tmp_path):
    cluster = fake(attack_paths="TIMEOUT")
    with pytest.raises(RuntimeError, match="Stage 3 ended in TIMEOUT"):
        pipeline.run_pipeline(fake_minerva.ITEM, tmp_path / "runs")
    (stage2,) = (tmp_path / "runs").glob("stage1-*/stage2-*")
    with closing(sqlite3.connect(stage2 / "scenarios.db")) as db:
        assert db.execute("SELECT count(*) FROM threat_scenarios").fetchone() == (1,)
        assert not db.execute("SELECT 1 FROM sqlite_schema WHERE name='attack_tree_passes'").fetchone()
    assert (stage2 / "attack-paths.partial.db").is_file()
    assert cluster.submitted[-1][0] == "attack_paths"


def test_attack_paths_resume_from_the_partial_database(fake, tmp_path):
    cluster = fake(attack_paths="TIMEOUT")
    with pytest.raises(RuntimeError, match="Stage 3 ended in TIMEOUT"):
        pipeline.run_pipeline(fake_minerva.ITEM, tmp_path / "runs")
    (stage2,) = (tmp_path / "runs").glob("stage1-*/stage2-*")
    partial = stage2 / "attack-paths.partial.db"

    cluster.final_states.clear()
    assert pipeline.run_attack_paths(stage2, resume_from=partial) == stage2 / "attack-trees.json"
    assert cluster.submitted[-1] == ("attack_paths", ["item-definition.json", "scenarios.db"])
    assert cluster.resumed
    with closing(sqlite3.connect(stage2 / "scenarios.db")) as db:
        assert db.execute("SELECT status FROM attack_tree_passes").fetchall() == [("completed",)]


def test_extra_slurm_options_are_added_to_every_job(tmp_path):
    source = tmp_path / "item-definition.json"
    source.write_bytes(b"{}")
    sent = {}
    with (
        patch.object(submit, "create_run_directory", lambda: "/remote/run"),
        patch.object(submit, "upload_job", lambda *args: None),
        patch.object(submit, "submit_job", lambda remote_dir, options: sent.setdefault("options", options) and "7"),
        patch.object(minerva, "EXTRA_SLURM_OPTIONS", ["--exclude=europa"]),
    ):
        run = minerva.submit_job(jobs.SCENARIOS_JOB, [source], verbose=False)
    assert run.job_id == "7"
    assert sent["options"] == (*jobs.SCENARIOS_JOB.slurm_options, "--exclude=europa")
