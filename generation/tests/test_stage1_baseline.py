import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tara_generation.agents.stage_1.agent import run_stage1_agent
from tara_generation.tools.scenarios import create_database


def call(name, arguments):
    return SimpleNamespace(id=name, function=SimpleNamespace(name=name, arguments=json.dumps(arguments)))


def reply(*calls):
    message = SimpleNamespace(tool_calls=calls, content="Finished")
    return SimpleNamespace(choices=[SimpleNamespace(message=message)])


class Stage1BaselineTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "tara_scenarios.db"
        create_database(self.db)
        self.client = Mock()

    def run_replies(self, *replies):
        self.client.chat.completions.create.side_effect = [
            reply(call("get_item_definition", {})), *replies,
        ]
        run_stage1_agent(item_definition={"item_definition": {"item_id": "TEST"}},
                         client=self.client, model="test", first_scenario_db=self.db)

    def test_stop_on_first_commit_even_with_multiple_calls_in_one_reply(self):
        fields = dict(component_id="C", component_name="Controller", trust_zone="Z", asil_level="QM",
                      interfaces=[], asset_id="A", asset_name="Test asset", cybersecurity_property="Integrity",
                      damage_scenario="Test consequence", safety_impact="Minor", operational_impact="Test impact",
                      threat_id="T1", threat_description="Test candidate", root_cause="Test assumption")
        save = "save_threat_scenario_to_db"
        # The schema rejects Minor. The agent must continue until the corrected save commits.
        self.run_replies(reply(call(save, fields)), reply(call(save, dict(fields, safety_impact="Moderate")),
                         call(save, dict(fields, safety_impact="Moderate", threat_id="T2"))))
        requests = self.client.chat.completions.create.call_args_list
        self.assertEqual([request.kwargs["tool_choice"] for request in requests], [
            {"type": "function", "function": {"name": "get_item_definition"}},
            "required",
            "required",
        ])
        self.assertEqual([tool["function"]["name"] for tool in requests[1].kwargs["tools"]], [save])
        self.assertEqual(requests[2].kwargs["tools"], requests[0].kwargs["tools"])
        db = sqlite3.connect(self.db)
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT threat_id FROM threat_scenarios").fetchall(), [("T1",)])
        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_final_text_without_a_save_fails(self):
        with self.assertRaisesRegex(RuntimeError, "without saving a scenario"):
            self.run_replies(reply())
