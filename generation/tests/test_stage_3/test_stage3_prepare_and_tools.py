import hashlib
import sqlite3
import sys
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

GENERATION = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GENERATION / "src"))

from tara_generation.agents.stage_3.prepare import prepare_database
from tara_generation.agents.stage_3.tools import build_stage3_validation_tools


class Stage3PrepareAndToolsTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)

        self.item_bytes = (
            b'{"item_definition":{"item_id":"AUTO-TEST","functions":[]},'
            b'"components":[{"component_id":"COMP-A","trust_zone":"Z1","interfaces":["INT-1"]}]}'
        )
        self.item_path = self.tmp / "item.json"
        self.item_path.write_bytes(self.item_bytes)
        self.item_sha = hashlib.sha256(self.item_bytes).hexdigest()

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
            conn.execute("INSERT INTO run_inputs VALUES (?, ?)", ("AUTO-TEST", self.item_sha))
            conn.execute(
                "INSERT INTO threat_scenarios VALUES (?, ?, ?)",
                ("ASSET-1:scenario:1", "ASSET-1", "Spoofed bus message"),
            )

    def test_prepare_database_imports_scenarios_and_hashes(self):
        out_db = self.tmp / "attack_trees.db"
        prepare_database(self.item_path, self.stage2_db, out_db)

        with closing(sqlite3.connect(out_db)) as conn:
            conn.row_factory = sqlite3.Row
            run_row = conn.execute("SELECT * FROM run_inputs").fetchone()
            self.assertEqual(run_row["item_id"], "AUTO-TEST")
            self.assertEqual(run_row["input_sha256"], self.item_sha)
            self.assertEqual(
                run_row["stage2_db_sha256"],
                hashlib.sha256(self.stage2_db.read_bytes()).hexdigest(),
            )

            scenarios = conn.execute("SELECT * FROM threat_scenarios").fetchall()
            self.assertEqual(len(scenarios), 1)
            self.assertEqual(scenarios[0]["threat_id"], "ASSET-1:scenario:1")

    def test_prepare_database_rejects_hash_mismatch_or_empty_scenarios(self):
        bad_item = self.tmp / "bad_item.json"
        bad_item.write_bytes(b'{"item_definition":{"item_id":"AUTO-TEST","functions":[]}}')
        with self.assertRaisesRegex(ValueError, "does not match"):
            prepare_database(bad_item, self.stage2_db, self.tmp / "fail1.db")

        with closing(sqlite3.connect(self.stage2_db)) as conn, conn:
            conn.execute("DELETE FROM threat_scenarios")
        with self.assertRaisesRegex(ValueError, "No threat scenarios"):
            prepare_database(self.item_path, self.stage2_db, self.tmp / "fail2.db")

    def test_stage3_tools_schema_and_execution(self):
        item = {
            "item_definition": {"item_id": "AUTO-TEST"},
            "components": [
                {"component_id": "COMP-A", "trust_zone": "Z1", "interfaces": ["INT-1"]},
                {"component_id": "COMP-B", "trust_zone": "Z2", "interfaces": ["INT-1"]},
            ],
            "connections": [
                {"connection_id": "CONN-1", "source_component": "COMP-A", "target_component": "COMP-B"}
            ],
        }
        tools = {t.name: t for t in build_stage3_validation_tools(item)}
        self.assertIn("validate_attack_node", tools)
        self.assertIn("validate_trust_zone_path", tools)

        node_ok = tools["validate_attack_node"].invoke({"component_id": "COMP-A", "entry_point": "INT-1"})
        self.assertTrue(node_ok["valid"])

        path_ok = tools["validate_trust_zone_path"].invoke(
            {"source_component_id": "COMP-A", "target_component_id": "COMP-B"}
        )
        self.assertTrue(path_ok["valid"])