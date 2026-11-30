import io
import json
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

from tara_generation.agents.stage_1.propose_asset import architecture_view, propose_assets
from tara_generation.agents.stage_1.tools import build_stage1_tools
from tara_generation.tools.item_definition import get_item_definition


class ScriptedModel(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


class ProposeAssetTest(unittest.TestCase):
    def test_reference_records_are_hidden_from_all_three_tools(self):
        architecture = Path(__file__).resolve().parents[2] / "shared/architecture"
        for name in ("bbw", "ota-adas"):
            item = get_item_definition(architecture / name / "item-definition.json")
            view = architecture_view(item)
            tools = {t.name: t for t in build_stage1_tools(view)}
            for collection in ("assets", "damage_scenarios"):
                self.assertEqual(tools["list_item_elements"].invoke({"kind": collection}), [])
            for asset in item["assets"]:
                ids = [asset["asset_id"]] + [row["damage_id"] for row in asset["damage_scenarios"]]
                for hidden_id in ids:
                    with self.subTest(item=name, hidden_id=hidden_id):
                        self.assertNotIn(hidden_id, json.dumps(view))
                        for tool in ("inspect_item_element", "get_related_elements"):
                            with self.assertRaisesRegex(ValueError, "Unknown element ID"):
                                tools[tool].invoke({"element_id": hidden_id})
                links = tools["get_related_elements"].invoke({"element_id": asset["parent_component"]})
                self.assertNotIn(asset["asset_id"], json.dumps(links))

    item = {"item_definition": {"functions": [
        {"function_id": "F1", "name": "Read position", "fields": [{"a/b~c": None}]},
        {"function_id": "F2", "name": "Display position"},
    ]}}
    candidate = {
        "name": "Position", "security_property": "Integrity",
        "justification": "An incorrect position would affect the display.",
        "evidence": [{"element_id": "F1", "pointer": "/item_definition/functions/0"}],
    }

    def inspect(self, element_id):
        return AIMessage(content="", tool_calls=[{
            "name": "inspect_item_element", "args": {"element_id": element_id}, "id": "lookup",
        }])

    def submit(self, *candidates):
        return AIMessage(content="", tool_calls=[{
            "name": "FunctionCandidates", "args": {"candidates": list(candidates)}, "id": "answer",
        }])

    def run_pass(self, *messages, function_id="F1"):
        model = ScriptedModel(messages=iter(messages))
        return propose_assets(model, self.item, function_id)

    def test_accepts_multiple_candidates_and_traces_the_inspection(self):
        second = dict(self.candidate, name="Position display")
        trace = io.StringIO()
        with redirect_stderr(trace):
            result = self.run_pass(self.inspect("F1"), self.submit(self.candidate, second))
        self.assertEqual(result, {"function_id": "F1", "candidates": [self.candidate, second]})
        events = [json.loads(line) for line in trace.getvalue().splitlines() if line.startswith("{")]
        self.assertEqual([event["event"] for event in events], ["tool_request", "tool_result", "model_answer"])
        self.assertEqual(events[1]["call_id"], events[0]["call_id"])
        self.assertEqual(events[1]["output"]["record"]["function_id"], "F1")

    def test_empty_requires_inspection_of_assigned_function_in_this_pass(self):
        self.assertEqual(self.run_pass(self.inspect("F1"), self.submit()), {"function_id": "F1", "candidates": []})
        with self.assertRaisesRegex(ValueError, "Inspect the assigned function"):
            self.run_pass(self.inspect("F2"), self.submit(), self.submit())

    def test_correction_reuses_the_prior_inspection(self):
        wrong = dict(self.candidate, evidence=[{"element_id": "F1", "pointer": "/functions/9"}])
        result = self.run_pass(self.inspect("F1"), self.submit(wrong), self.submit(self.candidate))
        self.assertEqual(result["candidates"], [self.candidate])

    def test_accepts_nested_field_of_inspected_record(self):
        pointer = "/item_definition/functions/0/fields/0/a~1b~0c"
        cited = dict(self.candidate, evidence=[{"element_id": "F1", "pointer": pointer}])
        result = self.run_pass(self.inspect("F1"), self.submit(cited))
        self.assertEqual(result["candidates"], [cited])

    def test_rejects_invalid_descendants_and_mismatched_records(self):
        for path in ("1/name", "0/missing", "0/fields/1", "0/fields/-", "0/name/0", "0/fields/0/a~2b"):
            with self.subTest(path=path):
                evidence = [{"element_id": "F1", "pointer": f"/item_definition/functions/{path}"}]
                wrong = dict(self.candidate, evidence=evidence)
                with self.assertRaisesRegex(ValueError, "Unsupported citation: F1"):
                    self.run_pass(self.inspect("F1"), self.inspect("F2"), self.submit(wrong), self.submit(wrong))

    def test_bbw_wrong_software_index_reports_the_matching_field(self):
        path = Path(__file__).resolve().parents[2] / "shared/architecture/bbw/item-definition.json"
        self.item = get_item_definition(path)
        prefix = "/components/3/hosted_software"
        field = "security_configuration/secoc_freshness_counter_enabled"
        citation = {"element_id": "COMP-EBCM", "pointer": f"{prefix}/0/{field}"}
        wrong = dict(self.candidate, evidence=[citation])
        with self.assertRaisesRegex(ValueError, f"Matching fields in this record: {prefix}/1/{field}"):
            self.run_pass(self.inspect("FUNC-BRK-03"), self.inspect("COMP-EBCM"),
                          self.submit(wrong), self.submit(wrong), function_id="FUNC-BRK-03")

    def test_rejects_uninspected_citation_even_on_second_candidate(self):
        wrong = dict(self.candidate, evidence=[{"element_id": "F2", "pointer": "/item_definition/functions/1"}])
        with self.assertRaisesRegex(ValueError, "Unsupported citation: F2"):
            self.run_pass(self.inspect("F1"), self.submit(self.candidate, wrong), self.submit(wrong))

    def test_unknown_function_fails_before_model_call(self):
        with self.assertRaisesRegex(ValueError, "Unknown element ID"):
            self.run_pass(function_id="missing")

    def test_raised_tool_errors_remain_visible(self):
        trace = io.StringIO()
        with redirect_stderr(trace), self.assertRaisesRegex(ValueError, "Unknown element ID"):
            self.run_pass(self.inspect("missing"))
        self.assertIn('"event": "tool_error"', trace.getvalue())
