import json
import unittest

from langchain_core.messages import AIMessage

from tara_generation.agents.stage_1.consolidate import consolidate
from test_propose_asset import ScriptedModel


class ConsolidateTest(unittest.TestCase):
    def setUp(self):
        self.inventory = {"schema_version": 1, "item_id": "ITEM", "input_sha256": "a" * 64,
                          "functions": []}
        for function_id, prop in [("F1", "Integrity"), ("F2", "Authenticity")]:
            self.inventory["functions"].append({
                "status": "completed", "function_id": function_id,
                "candidates": [{"candidate_id": function_id + ":1", "name": "Demand",
                                "security_property": prop, "justification": "Used by " + function_id,
                                "evidence": [{"element_id": "C1", "pointer": "/components/0"}]}],
            })

    def group(self, ids):
        answer = AIMessage(content="", tool_calls=[{
            "name": "Grouping", "id": "group",
            "args": {"groups": [{"name": "Demand", "candidate_ids": ids}]},
        }])
        return consolidate(ScriptedModel(messages=iter([answer])), json.dumps(self.inventory).encode())

    def test_merge_preserves_both_requirements(self):
        result = self.group(["F2:1", "F1:1"])
        self.assertEqual(result["review_status"], "unreviewed")
        asset, = result["assets"]
        for entry, requirement in zip(self.inventory["functions"], asset["requirements"], strict=True):
            candidate, = entry["candidates"]
            self.assertEqual(requirement, {
                "function_id": entry["function_id"], "source_candidate_id": candidate["candidate_id"],
                "security_property": candidate["security_property"].lower(),
                "rationale": candidate["justification"], "evidence": candidate["evidence"],
            })

    def test_rejects_invalid_groups(self):
        for ids in [["F1:1"], ["F1:1", "F2:1", "F1:1"], ["F1:1", "invented"]]:
            with self.subTest(ids=ids), self.assertRaisesRegex(ValueError, "Invalid grouping"):
                self.group(ids)

    def test_rejects_unfinished_inventory(self):
        self.inventory["functions"][0]["status"] = "pending"
        with self.assertRaises(ValueError):
            self.group([])
