import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tara_generation.agents.stage_2.batch import run_batch


class Stage2ResumeTest(unittest.TestCase):
    def test_only_failed_asset_runs_again_and_history_survives(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            item = root / "item.json"
            item.write_text(json.dumps({"item_definition": {"item_id": "I", "functions": [{"function_id": "F"}]}}))
            inventory = root / "inventory.json"
            assets = [{
                "asset_id": name, "name": name, "requirements": [{
                    "source_candidate_id": name + "-claim", "function_id": "F", "security_property": "integrity",
                    "rationale": "Needed by F", "evidence": [{"element_id": "F", "pointer": "/item_definition/functions/0"}],
                }],
            } for name in ("A", "B")]
            inventory.write_text(json.dumps({"schema_version": 1, "review_status": "unreviewed", "item_id": "I",
                                             "input_sha256": hashlib.sha256(item.read_bytes()).hexdigest(),
                                             "candidate_inventory_sha256": "0"*64, "assets": assets}))
            checkpoint = None
            for index, expected in enumerate((["A", "B"], ["B"], [])):
                output = root / str(index)
                output.mkdir()
                visited = []

                def pass_asset(model, source, database, asset_id, **kwargs):
                    visited.append(asset_id)
                    if index == 0 and asset_id == "B":
                        raise TimeoutError("deadline")
                    with sqlite3.connect(database) as db:
                        db.execute("INSERT INTO scenario_passes VALUES (?)", (asset_id,))
                    return 0

                with patch("tara_generation.agents.stage_2.batch.run_asset_pass", side_effect=pass_asset):
                    ok = run_batch(None, item, inventory, output, root/"mitre.db", resume_from=checkpoint)
                self.assertEqual(visited, expected)
                self.assertEqual(ok, index > 0)
                checkpoint = output / "scenarios.db"
                if index:
                    report = json.loads((output / "threat-scenarios.json").read_bytes())
                    self.assertEqual([a["outcome"] for a in report["assets"][1]["attempts"]], ["failed", "completed"])
