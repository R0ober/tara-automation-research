import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class Stage1LauncherTest(unittest.TestCase):
    def test_checkout_launcher_validates_input_from_another_directory(self):
        launcher = Path(__file__).resolve().parents[1] / "agents/stage_1_agent.py"
        with tempfile.TemporaryDirectory() as workdir:
            Path(workdir, "invalid.json").write_text("{}", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(launcher), "--item", "invalid.json"],
                cwd=workdir, capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Expected a non-empty item_definition.item_id", result.stderr)
