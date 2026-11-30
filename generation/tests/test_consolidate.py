import json

import pytest

from tara_generation.asset_identification.consolidate import consolidate
from tara_generation.errors import ModelAnswerError

from helpers import ScriptedModel, tool_call


@pytest.fixture
def inventory():
    functions = []
    for function_id, security_property in [("F1", "Integrity"), ("F2", "Authenticity")]:
        functions.append(
            {
                "status": "completed",
                "function_id": function_id,
                "candidates": [
                    {
                        "candidate_id": f"{function_id}:1",
                        "name": "Demand",
                        "security_property": security_property,
                        "justification": f"Used by {function_id}",
                        "evidence": [{"element_id": "C1", "pointer": "/components/0"}],
                    }
                ],
            }
        )
    return {"schema_version": 1, "item_id": "ITEM", "input_sha256": "a" * 64, "functions": functions}


def group(inventory, candidate_ids):
    answer = tool_call("Grouping", "group", groups=[{"name": "Demand", "candidate_ids": candidate_ids}])
    return consolidate(ScriptedModel(messages=iter([answer])), json.dumps(inventory).encode())


def test_a_merge_keeps_both_requirements(inventory):
    result = group(inventory, ["F2:1", "F1:1"])
    assert result["review_status"] == "unreviewed"
    (asset,) = result["assets"]
    assert asset["asset_id"] == "ITEM:asset:F1:1"
    for entry, requirement in zip(inventory["functions"], asset["requirements"], strict=True):
        (candidate,) = entry["candidates"]
        assert requirement == {
            "function_id": entry["function_id"],
            "source_candidate_id": candidate["candidate_id"],
            "security_property": candidate["security_property"].lower(),
            "rationale": candidate["justification"],
            "evidence": candidate["evidence"],
        }


@pytest.mark.parametrize("candidate_ids", [["F1:1"], ["F1:1", "F2:1", "F1:1"], ["F1:1", "invented"]])
def test_rejects_a_grouping_that_is_not_a_partition(inventory, candidate_ids):
    with pytest.raises(ModelAnswerError, match="Invalid grouping"):
        group(inventory, candidate_ids)


def test_rejects_an_unfinished_inventory(inventory):
    inventory["functions"][0]["status"] = "pending"
    with pytest.raises(ValueError):
        group(inventory, [])
