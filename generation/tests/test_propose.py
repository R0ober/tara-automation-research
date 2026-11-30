import io
import json
from contextlib import redirect_stderr

import pytest

from tara_generation.asset_identification.propose import architecture_view, propose_assets
from tara_generation.errors import ElementLookupError, InvalidCitationError
from tara_generation.llm.agent_tools import build_item_tools

from helpers import ScriptedModel, tool_call

ITEM = {
    "item_definition": {
        "functions": [
            {"function_id": "F1", "name": "Read position", "fields": [{"a/b~c": None}]},
            {"function_id": "F2", "name": "Display position"},
        ]
    }
}
CANDIDATE = {
    "name": "Position",
    "security_property": "Integrity",
    "justification": "An incorrect position would affect the display.",
    "evidence": [{"element_id": "F1", "pointer": "/item_definition/functions/0"}],
}


def inspect(element_id):
    return tool_call("inspect_item_element", "lookup", element_id=element_id)


def submit(*candidates):
    return tool_call("FunctionCandidates", "answer", candidates=list(candidates))


def run_pass(*replies, item=ITEM, function_id="F1"):
    return propose_assets(ScriptedModel(messages=iter(replies)), item, function_id)


def cite(pointer, element_id="F1"):
    return dict(CANDIDATE, evidence=[{"element_id": element_id, "pointer": pointer}])


def test_existing_assets_and_damage_scenarios_are_hidden_from_the_tools(bbw_item, ota_item):
    for item in (bbw_item, ota_item):
        view = architecture_view(item)
        tools = {tool.name: tool for tool in build_item_tools(view)}
        for collection in ("assets", "damage_scenarios"):
            assert tools["list_item_elements"].invoke({"kind": collection}) == []
        for asset in item["assets"]:
            hidden_ids = [asset["asset_id"]] + [row["damage_id"] for row in asset["damage_scenarios"]]
            for hidden_id in hidden_ids:
                assert hidden_id not in json.dumps(view)
                for name in ("inspect_item_element", "get_related_elements"):
                    with pytest.raises(ElementLookupError, match="Unknown element ID"):
                        tools[name].invoke({"element_id": hidden_id})
            links = tools["get_related_elements"].invoke({"element_id": asset["parent_component"]})
            assert asset["asset_id"] not in json.dumps(links)


def test_accepts_multiple_candidates_and_traces_the_inspection():
    second = dict(CANDIDATE, name="Position display")
    trace = io.StringIO()
    with redirect_stderr(trace):
        result = run_pass(inspect("F1"), submit(CANDIDATE, second))
    assert result == {"function_id": "F1", "candidates": [CANDIDATE, second]}

    events = [json.loads(line) for line in trace.getvalue().splitlines() if line.startswith("{")]
    assert [event["event"] for event in events] == ["tool_request", "tool_result", "model_answer"]
    assert events[1]["call_id"] == events[0]["call_id"]
    assert events[1]["output"]["record"]["function_id"] == "F1"


def test_an_empty_answer_still_requires_inspecting_the_assigned_function():
    assert run_pass(inspect("F1"), submit()) == {"function_id": "F1", "candidates": []}
    with pytest.raises(InvalidCitationError, match="Inspect the assigned function"):
        run_pass(inspect("F2"), submit(), submit())


def test_the_correction_reuses_the_earlier_inspection():
    wrong = cite("/functions/9")
    result = run_pass(inspect("F1"), submit(wrong), submit(CANDIDATE))
    assert result["candidates"] == [CANDIDATE]


def test_accepts_a_nested_field_of_an_inspected_record():
    cited = cite("/item_definition/functions/0/fields/0/a~1b~0c")
    assert run_pass(inspect("F1"), submit(cited))["candidates"] == [cited]


@pytest.mark.parametrize("path", ["1/name", "0/missing", "0/fields/1", "0/fields/-", "0/name/0", "0/fields/0/a~2b"])
def test_rejects_invalid_fields_and_other_records(path):
    wrong = cite(f"/item_definition/functions/{path}")
    with pytest.raises(InvalidCitationError, match="Unsupported citation: F1"):
        run_pass(inspect("F1"), inspect("F2"), submit(wrong), submit(wrong))


def test_a_wrong_index_lists_the_matching_field(bbw_item):
    prefix = "/components/3/hosted_software"
    field = "security_configuration/secoc_freshness_counter_enabled"
    wrong = cite(f"{prefix}/0/{field}", element_id="COMP-EBCM")
    with pytest.raises(InvalidCitationError, match=f"Matching fields in this record: {prefix}/1/{field}"):
        run_pass(
            inspect("FUNC-BRK-03"),
            inspect("COMP-EBCM"),
            submit(wrong),
            submit(wrong),
            item=bbw_item,
            function_id="FUNC-BRK-03",
        )


def test_rejects_an_uninspected_citation_even_in_the_second_candidate():
    wrong = cite("/item_definition/functions/1", element_id="F2")
    with pytest.raises(InvalidCitationError, match="Unsupported citation: F2"):
        run_pass(inspect("F1"), submit(CANDIDATE, wrong), submit(wrong))


def test_unknown_function_fails_before_calling_the_model():
    with pytest.raises(ElementLookupError, match="Unknown element ID"):
        run_pass(function_id="missing")


def test_tool_errors_are_raised_and_traced():
    trace = io.StringIO()
    with redirect_stderr(trace), pytest.raises(ElementLookupError, match="Unknown element ID"):
        run_pass(inspect("missing"))
    assert '"event": "tool_error"' in trace.getvalue()
