import hashlib
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

from tara_generation.agents.stage_1 import inventory


class ScriptedModel(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


class InventoryTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.item = Path(folder.name) / "item.json"
        self.output = Path(folder.name) / "asset-candidates.json"
        self.item.write_bytes(b'{"item_definition":{"item_id":"demo","functions":'
                              b'[{"function_id":"A"},{"function_id":"B"},{"function_id":"C"}]}}\n')

    def test_mixed_run_saves_each_pass_and_returns_failure(self):
        candidate = {"name": "Position", "security_property": "Integrity",
                     "justification": "Display needs accurate position.",
                     "evidence": [{"element_id": "A", "pointer": "/item_definition/functions/0"}]}
        snapshots = []

        def propose(model, item, function_id):
            snapshots.append(json.loads(self.output.read_text()))
            if function_id == "B":
                raise ValueError("unsupported citation")
            return {"function_id": function_id, "candidates": [candidate] if function_id == "A" else []}

        args = ["inventory", "--item", str(self.item), "--output", str(self.output)]
        with patch.object(sys, "argv", args), patch.object(inventory, "create_proposal_model"), \
             patch.object(inventory, "propose_assets", side_effect=propose), self.assertRaises(SystemExit) as exit:
            inventory.main()
        self.assertEqual(exit.exception.code, 1)
        self.assertEqual([entry["status"] for entry in snapshots[1]["functions"]], ["completed", "pending", "pending"])
        self.assertEqual(snapshots[2]["functions"][1]["status"], "failed")
        saved = json.loads(self.output.read_text())
        self.assertEqual(saved["input_sha256"], hashlib.sha256(self.item.read_bytes()).hexdigest())
        self.assertEqual(saved["item_id"], "demo")
        self.assertEqual(saved["functions"], [
            {"function_id": "A", "status": "completed", "candidates": [{"candidate_id": "A:1", **candidate}]},
            {"function_id": "B", "status": "failed", "error": "ValueError: unsupported citation"},
            {"function_id": "C", "status": "completed", "candidates": []},
        ])

    def test_interrupted_run_preserves_results_and_existing_output(self):
        replies = [{"function_id": "A", "candidates": []}, KeyboardInterrupt()]
        with patch.object(inventory, "propose_assets", side_effect=replies), self.assertRaises(KeyboardInterrupt):
            inventory.generate_inventory(None, self.item, self.output)
        before = self.output.read_bytes()
        statuses = [r["status"] for r in json.loads(before)["functions"]]
        self.assertEqual(statuses, ["completed", "pending", "pending"])
        with self.assertRaises(FileExistsError):
            inventory.generate_inventory(None, self.item, self.output)
        self.assertEqual(self.output.read_bytes(), before)

    def test_runs_real_inspections_for_all_bbw_functions(self):
        source = Path(__file__).resolve().parents[2] / "shared/architecture/bbw/item-definition.json"
        functions = json.loads(source.read_bytes())["item_definition"]["functions"]
        replies = []
        for entry in functions:
            replies.extend([
                AIMessage(content="", tool_calls=[{
                    "name": "inspect_item_element", "args": {"element_id": entry["function_id"]}, "id": "lookup",
                }]),
                AIMessage(content="", tool_calls=[{
                    "name": "FunctionCandidates", "args": {"candidates": []}, "id": "answer",
                }]),
            ])
        model = ScriptedModel(messages=iter(replies))
        result = inventory.generate_inventory(model, source, self.output)
        self.assertEqual(result["functions"], [
            {"function_id": entry["function_id"], "status": "completed", "candidates": []}
            for entry in functions
        ])
