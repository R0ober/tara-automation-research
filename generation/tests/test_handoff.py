import pytest

import helpers
from tara_generation import errors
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
    return item, source, tmp_path / "handoff.db"


def test_rejects_partial_run_even_with_a_saved_scenario(run):
    item, source, output = run
    with pytest.raises(errors.InvalidInputError, match="unfinished"):
        handoff.prepare_handoff(item, source, output)
    assert not output.exists()


def test_rejects_changed_item(run):
    item, source, output = run
    item.write_bytes(item.read_bytes() + b"\n")
    with pytest.raises(errors.InvalidInputError, match="SHA-256"):
        handoff.prepare_handoff(item, source, output)
    assert not output.exists()


def test_preserves_completed_database_and_refuses_overwrite(run):
    item, source, output = run
    with scenario_store.ScenarioStore.open(source) as store:
        store.save_scenarios("B", [])
        expected = list(store.db.iterdump())
    handoff.prepare_handoff(item, source, output)
    with scenario_store.ScenarioStore.open(output) as snapshot:
        assert list(snapshot.db.iterdump()) == expected
    with pytest.raises(FileExistsError):
        handoff.prepare_handoff(item, source, output)
