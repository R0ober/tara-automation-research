import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from generation.launcher.checks import (
    check_candidate_inventory,
    check_scenario_report,
    sha256_of_file,
    snapshot_checkpoint,
)
from generation.launcher.minerva import parse_job_state
from tara_generation.threat_scenarios.prepare import prepare_database
from tara_generation.threat_scenarios.store import ScenarioStore

from helpers import write_stage2_inputs


def check_functions(*function_ids):
    payload = {
        "input_sha256": "item-hash",
        "functions": [
            {"function_id": function_id, "status": "completed", "candidates": []} for function_id in function_ids
        ],
    }
    check_candidate_inventory(Path("asset-candidates.json"), payload, "item-hash", {"FUNC-01", "FUNC-02", "FUNC-03"})


def test_a_missing_function_is_reported():
    with pytest.raises(ValueError, match="Missing .*FUNC-02"):
        check_functions("FUNC-01", "FUNC-03")


def test_a_duplicate_function_is_reported():
    with pytest.raises(ValueError, match="Duplicate function FUNC-02"):
        check_functions("FUNC-01", "FUNC-02", "FUNC-02", "FUNC-03")


def test_empty_candidate_lists_and_any_order_are_valid():
    check_functions("FUNC-03", "FUNC-01", "FUNC-02")


def test_a_scenario_report_must_complete_every_asset():
    report = {
        "input_sha256": "i",
        "consolidated_inventory_sha256": "c",
        "assets": [{"asset_id": "B", "status": "completed"}, {"asset_id": "A", "status": "completed"}],
    }
    check_scenario_report(report, Path("out"), "i", "c", ["A", "B"])
    report["assets"][0]["status"] = "failed"
    with pytest.raises(ValueError, match="Incomplete or mismatched"):
        check_scenario_report(report, Path("out"), "i", "c", ["A", "B"])


@pytest.mark.parametrize(
    "output, expected",
    [
        ("123|COMPLETED\n", "COMPLETED"),
        ("123|CANCELLED by 1000\n", "CANCELLED"),
        ("123|RUNNING+\n", "RUNNING"),
        ("999|RUNNING\n", None),
        ("", None),
    ],
)
def test_parse_job_state(output, expected):
    assert parse_job_state(output, "123") == expected


def test_snapshot_checkpoint(tmp_path):
    item, inventory = write_stage2_inputs(tmp_path)
    database = tmp_path / "scenarios.db"
    prepare_database(item, inventory, database)
    item_sha, inventory_sha = sha256_of_file(item), sha256_of_file(inventory)

    with pytest.raises(ValueError, match="does not match"):
        snapshot_checkpoint(database, tmp_path / "wrong.db", "0" * 64, inventory_sha)

    copy = tmp_path / "copy.db"
    assert snapshot_checkpoint(database, copy, item_sha, inventory_sha)
    with closing(sqlite3.connect(copy)) as db:
        assert db.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 2

    with ScenarioStore.open(database) as store:
        store.save_scenarios("A", [])
        store.save_scenarios("B", [])
    assert not snapshot_checkpoint(database, tmp_path / "unused.db", item_sha, inventory_sha)
    assert not (tmp_path / "unused.db").exists()
