import io
from contextlib import redirect_stderr

import pytest

from tara_generation.errors import InvalidCitationError, InvalidInputError, ModelAnswerError
from tara_generation.threat_scenarios.asset_pass import citation_correction, run_asset_pass
from tara_generation.threat_scenarios.prepare import prepare_database
from tara_generation.threat_scenarios.store import ScenarioStore

from helpers import ScriptedModel, tool_call, write_stage2_inputs

GOOD_SCENARIO = {
    "description": "A forged request causes unwanted braking.",
    "requirement_ids": ["A-claim"],
    "evidence": [{"element_id": "F", "pointer": "/item_definition/functions/0/name"}],
    "damage_links": [{"pointer": "/assets/0/damage_scenarios/0", "rationale": "Unwanted braking."}],
    "assumptions": [],
}


@pytest.fixture
def run(tmp_path):
    """Prepares a database and returns a function that runs asset A's pass with one scripted answer."""
    item, inventory = write_stage2_inputs(tmp_path)
    database = tmp_path / "scenarios.db"
    prepare_database(item, inventory, database)

    def run_with_answer(*scenarios):
        answer = tool_call("AssetScenarios", "answer", scenarios=list(scenarios))
        with ScenarioStore.open(database) as store, redirect_stderr(io.StringIO()):
            return run_asset_pass(ScriptedModel(messages=iter([answer])), item, store, "A")

    run_with_answer.database = database
    return run_with_answer


def saved_report(database):
    with ScenarioStore.open(database) as store:
        return {asset["asset_id"]: asset for asset in store.build_report()["assets"]}


def test_saves_a_valid_answer(run):
    assert run(GOOD_SCENARIO) == 1
    asset = saved_report(run.database)["A"]
    assert asset["status"] == "completed"
    (scenario,) = asset["scenarios"]
    assert scenario["threat_id"] == "A:scenario:1"
    assert scenario["damage_links"][0]["damage_id"] == "DS-1"


def test_an_empty_answer_completes_the_asset(run):
    assert run() == 0
    assert saved_report(run.database)["A"]["status"] == "completed"


def test_the_same_asset_cannot_complete_twice(run):
    run()
    with pytest.raises(InvalidInputError, match="already completed"):
        run()


@pytest.mark.parametrize(
    "change, error, message",
    [
        ({"requirement_ids": ["B-claim"]}, ModelAnswerError, "outside the assigned asset"),
        ({"damage_links": [{"pointer": "/assets/9", "rationale": "x"}]}, ModelAnswerError, "Unknown damage"),
        ({"evidence": [{"element_id": "F", "pointer": "/assets/0"}]}, InvalidCitationError, "Evidence outside F"),
        (
            {"evidence": [{"element_id": "F", "pointer": "/item_definition/functions/0/nam"}]},
            InvalidCitationError,
            "Invalid evidence pointer: /item_definition/functions/0/nam",
        ),
    ],
)
def test_a_rejected_answer_saves_nothing(run, change, error, message):
    with pytest.raises(error, match=message):
        run(GOOD_SCENARIO, dict(GOOD_SCENARIO, **change))
    assert saved_report(run.database)["A"]["status"] == "pending"


def test_correction_hint_lists_fields_with_the_same_name():
    item = {"components": [{"component_id": "C", "software": [{"name": "a"}, {"version": "1"}]}]}
    previous_error = "InvalidCitationError: Invalid evidence pointer: /components/0/software/0/version"
    assert citation_correction(item, previous_error) == {
        "rejected": "/components/0/software/0/version",
        "matching_fields": ["/components/0/software/1/version"],
        "instruction": "Inspect the record and cite a supported field or drop the claim.",
    }


@pytest.mark.parametrize(
    "previous_error",
    [
        None,
        "TimeoutError: deadline",
        "ValueError: Invalid evidence pointer: /components",  # not inside a record
        "ValueError: Invalid evidence pointer: /unknown/0/x",  # not a collection of the item
    ],
)
def test_no_correction_hint_for_other_errors(previous_error):
    item = {"components": [{"component_id": "C"}]}
    assert citation_correction(item, previous_error) is None
