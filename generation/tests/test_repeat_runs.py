"""Repeated runs for evaluation, with Minerva replaced by a fake (see fake_minerva.py)."""

import json
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import fake_minerva
import pytest

from generation.launcher import minerva, repeat_runs, review_and_submit


@pytest.fixture
def run_cli(tmp_path):
    """Runs the command line with the approval replaced, and returns the exit code."""
    item = tmp_path / "item-definition.json"
    item.write_bytes(fake_minerva.ITEM)

    def run(*arguments: str) -> int:
        argv = ["repeat_runs", *arguments, "--experiment", "exp", "--output-root", str(tmp_path / "runs")]
        argv = [str(item) if argument == "ITEM" else argument for argument in argv]
        with (
            patch.object(sys, "argv", argv),
            patch.object(review_and_submit, "approve_item", lambda path: Path(path).read_bytes()),
        ):
            try:
                return repeat_runs.main()
            except SystemExit as exit:
                return exit.code

    return run


def status_of(run: Path) -> dict:
    return json.loads((run / "status.json").read_text())


def tree_statuses(database: Path) -> list[tuple]:
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='attack_tree_passes'").fetchone():
            return []
        return db.execute("SELECT threat_id, status FROM attack_tree_passes").fetchall()


def test_full_runs_keep_every_stage_in_flat_run_folders(fake, run_cli, tmp_path):
    cluster = fake()
    assert run_cli("full", "--item", "ITEM", "--runs", "2", "--parallel", "2") == 0

    folder = tmp_path / "runs/exp/full-pipeline"
    assert sorted(path.name for path in folder.glob("run-*")) == ["run-01", "run-02"]
    for run in folder.glob("run-*"):
        for name in [
            "item-definition.json",
            "asset-candidates.json",
            "consolidated-inventory.json",
            "scenarios.db",
            "threat-scenarios.json",
            "attack-trees.json",
        ]:
            assert (run / name).is_file(), name
        assert not (run / "attack-paths.partial.db").exists()
        status = status_of(run)
        assert status["state"] == "completed"
        assert "step" not in status
        assert status["trees"] == {"threat_scenarios": 1, "completed": 1, "failed": 0}
    assert [operation for operation, _ in cluster.submitted].count("attack_paths") == 2

    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["mode"] == "full"
    assert manifest["client_image_sha256"]
    assert "ATTACK_PATH_CHAT" in manifest["chat_settings"]


def test_more_runs_continue_the_numbering(fake, run_cli, tmp_path):
    fake()
    assert run_cli("full", "--item", "ITEM", "--runs", "1") == 0
    assert run_cli("full", "--item", "ITEM", "--runs", "2") == 0
    folder = tmp_path / "runs/exp/full-pipeline"
    assert sorted(path.name for path in folder.glob("run-*")) == ["run-01", "run-02", "run-03"]


def test_more_runs_with_a_different_image_are_refused(fake, run_cli, tmp_path, capsys):
    fake()
    assert run_cli("full", "--item", "ITEM", "--runs", "1") == 0
    minerva.IMAGE.write_bytes(b"another image")
    assert run_cli("full", "--item", "ITEM", "--runs", "1") == 1
    assert "client_image_sha256" in capsys.readouterr().err
    assert len(list((tmp_path / "runs/exp/full-pipeline").glob("run-*"))) == 1


def test_a_failed_full_run_is_recorded_and_the_others_continue(fake, run_cli, tmp_path):
    fake(scenarios="TIMEOUT")
    assert run_cli("full", "--item", "ITEM", "--runs", "2") == 1
    for run in (tmp_path / "runs/exp/full-pipeline").glob("run-*"):
        status = status_of(run)
        assert status["state"] == "failed"
        assert status["step"] == "stage2"
        assert "TIMEOUT" in status["error"]


def test_stage3_runs_share_one_base_made_from_the_item(fake, run_cli, tmp_path):
    cluster = fake()
    assert run_cli("stage3", "--item", "ITEM", "--runs", "3", "--parallel", "3") == 0

    folder = tmp_path / "runs/exp/stage3"
    base = folder / "base"
    assert tree_statuses(base / "scenarios.db") == []
    assert [operation for operation, _ in cluster.submitted] == [
        "inventory",
        "consolidate",
        "scenarios",
        "attack_paths",
        "attack_paths",
        "attack_paths",
    ]
    for run in folder.glob("run-*"):
        assert tree_statuses(run / "scenarios.db") == [("T1", "completed")]
        assert (run / "attack-trees.json").is_file()
        assert status_of(run)["state"] == "completed"
    assert not list(folder.glob(".base-*"))

    # Adding runs reuses the base without running Stage 1 and 2 again.
    assert run_cli("stage3", "--runs", "1") == 0
    assert [operation for operation, _ in cluster.submitted].count("scenarios") == 1
    assert (folder / "run-04/scenarios.db").is_file()


def test_stage3_base_from_an_existing_stage2_folder(fake, run_cli, tmp_path):
    fake(attack_paths="TIMEOUT")
    assert run_cli("full", "--item", "ITEM", "--runs", "1") == 1
    full_run = tmp_path / "runs/exp/full-pipeline/run-01"
    # The failed Stage 3 kept its partial trees, so this folder cannot be a base.
    assert tree_statuses(full_run / "scenarios.db") == [("T1", "completed")]
    assert status_of(full_run)["step"] == "stage3"
    assert run_cli("stage3", "--stage2-dir", str(full_run), "--runs", "1") == 1
    assert not (tmp_path / "runs/exp/stage3/base").exists()
    assert not list((tmp_path / "runs/exp/stage3").glob(".base-*"))


def test_stage3_failure_keeps_the_partial_trees(fake, run_cli, tmp_path):
    cluster = fake()
    assert run_cli("stage3", "--item", "ITEM", "--runs", "1") == 0
    cluster.final_states["attack_paths"] = "FAILED"
    assert run_cli("stage3", "--runs", "1") == 1

    run = tmp_path / "runs/exp/stage3/run-02"
    assert not (run / "attack-paths.partial.db").exists()
    assert tree_statuses(run / "scenarios.db") == [("T1", "completed")]
    status = status_of(run)
    assert (status["state"], status["step"]) == ("failed", "stage3")


def test_an_image_older_than_the_code_is_refused(fake, tmp_path):
    fake()
    old = minerva.IMAGE.stat().st_mtime - 10
    os.utime(minerva.IMAGE, (old, old))
    newest = tmp_path / "src/tara_generation/new.py"
    newest.parent.mkdir(parents=True)
    newest.write_text("")
    with patch.object(repeat_runs, "SOURCE", tmp_path / "src"):
        with pytest.raises(ValueError, match="Rebuild"):
            repeat_runs.check_image_is_current()


def test_resume_retries_only_unfinished_runs_and_keeps_the_first_attempt(fake, run_cli, tmp_path):
    cluster = fake()
    assert run_cli("stage3", "--item", "ITEM", "--runs", "1") == 0
    cluster.final_states["attack_paths"] = "FAILED"
    assert run_cli("stage3", "--runs", "1") == 1
    folder = tmp_path / "runs/exp/stage3"
    first_attempt = status_of(folder / "run-02")
    # The fake completes every tree, so make run-02 look like it has one left to do.
    with closing(sqlite3.connect(folder / "run-02/scenarios.db")) as db, db:
        db.execute("UPDATE attack_tree_passes SET status='failed', error='x'")

    cluster.final_states.clear()
    submitted = len(cluster.submitted)
    assert run_cli("stage3", "--resume") == 0

    assert len(cluster.submitted) == submitted + 1
    assert cluster.resumed
    status = status_of(folder / "run-02")
    assert status["state"] == "completed"
    assert status["trees"]["completed"] == 1
    assert status["resumed"][0]["trees"] == first_attempt["trees"]
    assert status["started_at"] == first_attempt["started_at"]
    assert "FAILED" in status["resumed"][0]["error"]
    assert status_of(folder / "run-01").get("resumed") is None
    assert run_cli("stage3", "--resume") == 0
    assert len(cluster.submitted) == submitted + 1
