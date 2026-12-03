import pytest

import helpers
from tara_generation import errors, files
from tara_generation.threat_scenarios import handoff, prepare, scenario_store


@pytest.fixture
def run(tmp_path):
    item, inventory = helpers.write_stage2_inputs(tmp_path)
    source = tmp_path / "scenarios.db"
    prepare.prepare_database(item, inventory, source)
    with scenario_store.ScenarioStore.open(source) as store:
        store.save_scenarios("A", [scenario_store.NewScenario(
            description="Example", requirement_ids=["A-claim"], evidence=[],
            damage_links=[("/assets/0/damage_scenarios/0", "Example consequence")], assumptions=[],
        )])
    return item, source, files.sha256_of_file(inventory)


def test_rejects_partial_run_even_with_a_saved_scenario(run):
    item, source, digest = run
    before = source.read_bytes()
    with pytest.raises(errors.InvalidInputError, match="unfinished"):
        handoff.verify_completed_run(item, source, digest)
    assert source.read_bytes() == before


def test_rejects_changed_inputs(run):
    item, source, digest = run
    with pytest.raises(errors.InvalidInputError, match="inventory"):
        handoff.verify_completed_run(item, source, "0" * 64)
    item.write_bytes(item.read_bytes() + b"\n")
    with pytest.raises(errors.InvalidInputError, match="SHA-256"):
        handoff.verify_completed_run(item, source, digest)


def test_returns_original_completed_database_without_writing(run):
    item, source, digest = run
    with scenario_store.ScenarioStore.open(source) as store:
        store.save_scenarios("B", [])
    before = source.read_bytes()
    assert handoff.verify_completed_run(item, source, digest) == source
    assert source.read_bytes() == before
