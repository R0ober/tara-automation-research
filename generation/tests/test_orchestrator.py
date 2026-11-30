import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrator import _validate_inventory


class InventoryCoverageTest(unittest.TestCase):
    def validate(self, *ids):
        payload = {
            "input_sha256": "item-hash",
            "functions": [
                {"function_id": fid, "status": "completed", "candidates": []} for fid in ids
            ],
        }
        _validate_inventory(Path("asset-candidates.json"), payload, "item-hash",
                            {"FUNC-01", "FUNC-02", "FUNC-03"})

    def test_missing_ota_function(self):
        with self.assertRaisesRegex(ValueError, "Missing .*FUNC-02"):
            self.validate("FUNC-01", "FUNC-03")

    def test_duplicate_function(self):
        with self.assertRaisesRegex(ValueError, "Duplicate function FUNC-02"):
            self.validate("FUNC-01", "FUNC-02", "FUNC-02", "FUNC-03")

    def test_empty_candidate_lists_and_reordered_functions_are_valid(self):
        self.validate("FUNC-03", "FUNC-01", "FUNC-02")
