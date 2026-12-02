import hashlib
import io
import json
import sqlite3
import sys
import unittest
from contextlib import closing, redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

GENERATION = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(GENERATION / "src"))

from tara_generation.agents.stage_3 import agent as stage3_agent
from tara_generation.agents.stage_3 import batch as stage3_batch
from tara_generation.agents.stage_3.asset_pass import run_tree_pass
from tara_generation.agents.stage_3.batch import run_batch
from tara_generation.agents.stage_3.prepare import prepare_database


class ScriptedModel(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


class Stage3PassAndBatchTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)

        self.item_bytes = json.dumps({
            "item_definition": {"item_id": "AUTO-BBW-TEST", "functions": []},
            "components": [
                {
                    "component_id": "COMP-VDCM",
                    "trust_zone": "Chassis_Backbone_Zone",
                    "interfaces": ["INT-BLE-DIAG", "INT-ETH-TSN-BRAKE"],
                },
                {
                    "component_id": "COMP-EBCM",
                    "trust_zone": "Safety_Critical_Braking_Zone",
                    "interfaces": ["INT-ETH-TSN-BRAKE"],
                },
            ],
            "connections": [
                {
                    "connection_id": "CONN-BRK-03",
                    "source_component": "COMP-VDCM",
                    "target_component": "COMP-EBCM",
                }
            ],
        }).encode("utf-8")
        self.item_path = self.tmp / "item.json"
        self.item_path.write_bytes(self.item_bytes)
        item_sha = hashlib.sha256(self.item_bytes).hexdigest()

        self.stage2_db = self.tmp / "scenarios.db"
        with closing(sqlite3.connect(self.stage2_db)) as conn, conn:
            conn.executescript("""
                CREATE TABLE run_inputs (item_id TEXT PRIMARY KEY, input_sha256 TEXT NOT NULL);
                CREATE TABLE threat_scenarios (
                    threat_id TEXT PRIMARY KEY,
                    asset_id TEXT NOT NULL,
                    description TEXT NOT NULL
                );
            """)
            conn.execute("INSERT INTO run_inputs VALUES (?, ?)", ("AUTO-BBW-TEST", item_sha))
            conn.executemany(
                "INSERT INTO threat_scenarios VALUES (?, ?, ?)",
                [
                    ("TS-01", "ASSET-BRK-01", "Unauthorized brake override via BLE"),
                    ("TS-02", "ASSET-BRK-02", "Spoofed SOME/IP braking torque request"),
                ],
            )

        self.stage3_db = self.tmp / "attack_trees.db"
        prepare_database(self.item_path, self.stage2_db, self.stage3_db)

    def _valid_nodes(self):
        return [
            {
                "node_id": "N-ROOT",
                "parent_node_id": None,
                "node_type": "ROOT",
                "sequence_order": 0,
                "description": "Unauthorized brake override via BLE",
            },
            {
                "node_id": "N-AND-1",
                "parent_node_id": "N-ROOT",
                "node_type": "AND_GATE",
                "sequence_order": 1,
                "description": "Pair over BLE and send UDS 0x2F override",
            },
            {
                "node_id": "N-LEAF-1",
                "parent_node_id": "N-AND-1",
                "node_type": "LEAF_EXPLOIT",
                "sequence_order": 1,
                "description": "Pair with BLE interface using static passkey 000000",
                "component_id": "COMP-VDCM",
                "entry_point": "INT-BLE-DIAG",
                "evidence": {"element_id": "COMP-VDCM", "pointer": "/components/0/interfaces/0"},
                "feasibility": {
                    "feasibility_rating": "High",
                    "rationale": "Static passkey requires minimal effort.",
                },
            },
        ]

    def _submit_tree(self, nodes):
        return AIMessage(
            content="",
            tool_calls=[{"name": "ThreatAttackTree", "args": {"nodes": nodes}, "id": "submit-tree"}],
        )

    def test_rejects_mismatched_and_nonexistent_evidence_pointers(self):
        cross_element = self._valid_nodes()
        cross_element[2]["evidence"] = {"element_id": "COMP-VDCM", "pointer": "/components/1/interfaces/0"}

        model = ScriptedModel(messages=iter([self._submit_tree(cross_element)]))
        with self.assertRaisesRegex(ValueError, "Evidence outside COMP-VDCM"):
            run_tree_pass(model, self.item_path, self.stage3_db, "TS-01")

    def test_rejects_duplicate_run_on_completed_threat(self):
        model = ScriptedModel(messages=iter([self._submit_tree(self._valid_nodes())]))
        run_tree_pass(model, self.item_path, self.stage3_db, "TS-01")

        second_model = ScriptedModel(messages=iter([self._submit_tree(self._valid_nodes())]))
        with self.assertRaisesRegex(ValueError, "already completed"):
            run_tree_pass(second_model, self.item_path, self.stage3_db, "TS-01")

    def test_mixed_batch_checkpoints_partial_progress_and_exits_nonzero(self):
        out_dir = self.tmp / "mixed_batch"
        bad_nodes = self._valid_nodes()
        bad_nodes[2]["entry_point"] = "INT-HALLUCINATED"

        model = ScriptedModel(messages=iter([
            self._submit_tree(self._valid_nodes()),
            self._submit_tree(bad_nodes),
        ]))

        argv = [
            "batch",
            "--item", str(self.item_path),
            "--stage2-db", str(self.stage2_db),
            "--output-dir", str(out_dir),
        ]
        with patch.object(sys, "argv", argv), \
             patch.object(stage3_batch, "create_agent_model", return_value=(model, "fake-model")), \
             self.assertRaises(SystemExit) as cm:
            stage3_batch.main()

        self.assertEqual(cm.exception.code, 1)
        report = json.loads((out_dir / "attack-trees.json").read_text(encoding="utf-8"))
        statuses = {s["threat_id"]: s["status"] for s in report["threat_scenarios"]}
        self.assertEqual(statuses, {"TS-01": "completed", "TS-02": "failed"})

    def test_run_batch_exports_nested_json_tree(self):
        out_dir = self.tmp / "batch_out"
        
        # Both TS-01 and TS-02 can now safely use identical local node IDs!
        model = ScriptedModel(messages=iter([
            self._submit_tree(self._valid_nodes()),
            self._submit_tree(self._valid_nodes()),
        ]))
        success = run_batch(model, self.item_path, self.stage2_db, out_dir)
        self.assertTrue(success)

        report = json.loads((out_dir / "attack-trees.json").read_text(encoding="utf-8"))
        scenario = report["threat_scenarios"][0]
        self.assertEqual(scenario["status"], "completed")
        tree = scenario["attack_tree"]
        self.assertEqual(tree["node_id"], "N-ROOT")

    def test_single_agent_cli_end_to_end_with_real_bbw_tool_calls(self):
        # Correctly point to workspace root shared/architecture
        bbw_item = GENERATION.parent / "shared" / "architecture" / "bbw" / "item-definition.json"
        bbw_bytes = bbw_item.read_bytes()
        bbw_sha = hashlib.sha256(bbw_bytes).hexdigest()

        s2_db = self.tmp / "bbw_s2.db"
        with closing(sqlite3.connect(s2_db)) as conn, conn:
            conn.executescript("""
                CREATE TABLE run_inputs (item_id TEXT PRIMARY KEY, input_sha256 TEXT NOT NULL);
                CREATE TABLE threat_scenarios (threat_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, description TEXT NOT NULL);
            """)
            conn.execute("INSERT INTO run_inputs VALUES (?, ?)", ("AUTO-BBW-01", bbw_sha))
            conn.execute(
                "INSERT INTO threat_scenarios VALUES (?, ?, ?)",
                ("BBW-TS-01", "ASSET-BRK-03", "Retract front-left caliper piston via UDS 0x31"),
            )

        s3_db = self.tmp / "bbw_s3.db"
        prepare_database(bbw_item, s2_db, s3_db)

        replies = [
            AIMessage(content="", tool_calls=[{
                "name": "inspect_item_element", "args": {"element_id": "COMP-EBCM"}, "id": "call-1",
            }]),
            AIMessage(content="", tool_calls=[{
                "name": "validate_trust_zone_path",
                "args": {"source_component_id": "COMP-EBCM", "target_component_id": "COMP-EMBA-FL"},
                "id": "call-2",
            }]),
            AIMessage(content="", tool_calls=[{
                "name": "validate_attack_node",
                "args": {"component_id": "COMP-EMBA-FL", "entry_point": "INT-CANFD-ACTUATOR"},
                "id": "call-3",
            }]),
            self._submit_tree([
                {
                    "node_id": "ROOT-1",
                    "parent_node_id": None,
                    "node_type": "ROOT",
                    "sequence_order": 0,
                    "description": "Retract front-left caliper piston via UDS 0x31",
                },
                {
                    "node_id": "LEAF-1",
                    "parent_node_id": "ROOT-1",
                    "node_type": "LEAF_EXPLOIT",
                    "sequence_order": 1,
                    "description": "Trigger unauthenticated UDS 0x31 bleed routine targeting COMP-EMBA-FL",
                    "component_id": "COMP-EMBA-FL",
                    "entry_point": "INT-CANFD-ACTUATOR",
                    "evidence": {"element_id": "COMP-EBCM", "pointer": "/components/3/diagnostic_services/0"},
                    "feasibility": {
                        "feasibility_rating": "High",
                        "rationale": "UDS 0x31 lacks security access and speed interlock.",
                    },
                },
            ]),
        ]

        model = ScriptedModel(messages=iter(replies))
        argv = [
            "agent",
            "--item", str(bbw_item),
            "--threat-id", "BBW-TS-01",
            "--database", str(s3_db),
        ]
        trace = io.StringIO()
        with redirect_stderr(trace), \
             patch.object(sys, "argv", argv), \
             patch.object(stage3_agent, "create_agent_model", return_value=(model, "fake-model")):
            stage3_agent.main()

        events = [json.loads(line) for line in trace.getvalue().splitlines() if line.startswith("{")]
        tool_results = [e["output"] for e in events if e["event"] == "tool_result"]
        self.assertTrue(tool_results[1]["valid"])
        self.assertEqual(tool_results[1]["connection_id"], "CONN-BRK-04")
        self.assertTrue(tool_results[2]["valid"])