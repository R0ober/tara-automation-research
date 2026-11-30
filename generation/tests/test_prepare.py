import json

import pytest

from tara_generation.errors import InvalidCitationError, InvalidInputError
from tara_generation.threat_scenarios.prepare import prepare_database
from tara_generation.threat_scenarios.store import ScenarioStore

from helpers import write_stage2_inputs


def edit_requirement(inventory, **changes):
    data = json.loads(inventory.read_text())
    data["assets"][0]["requirements"][0].update(changes)
    inventory.write_text(json.dumps(data))


def test_creates_a_database_with_every_input(tmp_path):
    item, inventory = write_stage2_inputs(tmp_path)
    database = tmp_path / "scenarios.db"
    prepare_database(item, inventory, database)

    with ScenarioStore.open(database) as store:
        assert store.unfinished_assets() == [("A", None), ("B", None)]
        context = store.load_asset_context("A")
    assert context.requirement_ids() == {"A-claim"}
    assert context.damage_pointers() == {"/assets/0/damage_scenarios/0"}


def test_never_overwrites_an_existing_database(tmp_path):
    item, inventory = write_stage2_inputs(tmp_path)
    database = tmp_path / "scenarios.db"
    database.write_text("keep me")
    with pytest.raises(FileExistsError):
        prepare_database(item, inventory, database)
    assert database.read_text() == "keep me"


def test_rejects_an_inventory_from_another_item(tmp_path):
    item, inventory = write_stage2_inputs(tmp_path)
    item.write_text(item.read_text() + " ")  # Same content, different bytes, different SHA-256.
    with pytest.raises(InvalidInputError, match="does not match"):
        prepare_database(item, inventory, tmp_path / "scenarios.db")


def test_rejects_an_unknown_function(tmp_path):
    item, inventory = write_stage2_inputs(tmp_path)
    edit_requirement(inventory, function_id="NOPE")
    with pytest.raises(InvalidInputError, match="Unknown function NOPE"):
        prepare_database(item, inventory, tmp_path / "scenarios.db")


@pytest.mark.parametrize(
    "pointer, message",
    [
        ("/item_definition/functions/0/missing", "Unknown evidence pointer"),
        ("/assets/0", "Citation outside F"),
    ],
)
def test_rejects_invalid_citations(tmp_path, pointer, message):
    item, inventory = write_stage2_inputs(tmp_path)
    edit_requirement(inventory, evidence=[{"element_id": "F", "pointer": pointer}])
    with pytest.raises(InvalidCitationError, match=message):
        prepare_database(item, inventory, tmp_path / "scenarios.db")
    assert not (tmp_path / "scenarios.db").exists()
