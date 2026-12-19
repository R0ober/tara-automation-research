import json
import sys
from unittest.mock import patch

import pytest

from tara_generation import config, files
from tara_generation.asset_identification import candidates, propose

import helpers

CANDIDATE = {
    "name": "Position",
    "security_property": "Integrity",
    "justification": "Display needs accurate position.",
    "evidence": [{"element_id": "A", "pointer": "/item_definition/functions/0"}],
}


@pytest.fixture
def item(tmp_path):
    path = tmp_path / "item.json"
    path.write_bytes(
        b'{"item_definition":{"item_id":"demo","functions":'
        b'[{"function_id":"A"},{"function_id":"B"},{"function_id":"C"}]}}\n'
    )
    return path


@pytest.fixture
def output(tmp_path):
    return tmp_path / "asset-candidates.json"


def test_saves_after_each_pass_and_exits_with_failure(item, output):
    snapshots = []

    def fake_propose(model, item_document, function_id):
        snapshots.append(json.loads(output.read_text()))
        if function_id == "B":
            raise ValueError("unsupported citation")
        return {"function_id": function_id, "candidates": [CANDIDATE] if function_id == "A" else []}

    argv = ["candidates", "--item", str(item), "--output", str(output)]
    with (
        patch.object(sys, "argv", argv),
        patch.object(config, "create_chat_model"),
        patch.object(propose, "propose_assets", side_effect=fake_propose),
        pytest.raises(SystemExit) as exit_info,
    ):
        candidates.main()

    assert exit_info.value.code == 1
    assert [entry["status"] for entry in snapshots[1]["functions"]] == ["completed", "pending", "pending"]
    assert snapshots[2]["functions"][1]["status"] == "failed"
    saved = json.loads(output.read_text())
    assert saved["input_sha256"] == files.sha256_of_file(item)
    assert saved["item_id"] == "demo"
    assert saved["functions"] == [
        {"function_id": "A", "status": "completed", "candidates": [{"candidate_id": "A:1", **CANDIDATE}]},
        {"function_id": "B", "status": "failed", "error": "ValueError: unsupported citation"},
        {"function_id": "C", "status": "completed", "candidates": []},
    ]


def test_an_interrupted_run_keeps_its_results_and_never_overwrites(item, output):
    replies = [{"function_id": "A", "candidates": []}, KeyboardInterrupt()]
    with patch.object(propose, "propose_assets", side_effect=replies), pytest.raises(KeyboardInterrupt):
        candidates.generate_candidate_inventory(None, item, output)
    before = output.read_bytes()
    assert [entry["status"] for entry in json.loads(before)["functions"]] == ["completed", "pending", "pending"]

    with pytest.raises(FileExistsError):
        candidates.generate_candidate_inventory(None, item, output)
    assert output.read_bytes() == before


def test_runs_real_inspections_for_every_bbw_function(output):
    functions = json.loads(helpers.BBW_ITEM.read_bytes())["item_definition"]["functions"]
    replies = []
    for function in functions:
        replies.append(helpers.tool_call("inspect_item_element", "lookup", element_id=function["function_id"]))
        replies.append(helpers.tool_call("FunctionCandidates", "answer", candidates=[]))

    result = candidates.generate_candidate_inventory(
        helpers.ScriptedModel(messages=iter(replies)), helpers.BBW_ITEM, output
    )
    assert result["functions"] == [
        {"function_id": function["function_id"], "status": "completed", "candidates": []} for function in functions
    ]
