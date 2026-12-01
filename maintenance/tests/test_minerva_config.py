"""Offline tests for Minerva Pi configuration and job artifacts."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from experiments.minerva.configure_pi_models import build_models_config, main

MAINTENANCE_ROOT = Path(__file__).resolve().parents[1]
MINERVA_DIR = MAINTENANCE_ROOT / "experiments" / "minerva"


class MinervaConfigTests(unittest.TestCase):
    def test_build_models_config_normalizes_v1_suffix(self) -> None:
        config = build_models_config("http://127.0.0.1:12345", model_id="qwen-test")
        provider = config["providers"]["llama-cpp"]
        self.assertEqual(provider["baseUrl"], "http://127.0.0.1:12345/v1")
        self.assertEqual(provider["api"], "openai-completions")
        self.assertEqual(provider["models"][0]["id"], "qwen-test")

        config_with_v1 = build_models_config("http://127.0.0.1:12345/v1/")
        self.assertEqual(
            config_with_v1["providers"]["llama-cpp"]["baseUrl"],
            "http://127.0.0.1:12345/v1",
        )

    def test_configure_pi_models_cli_writes_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "agent" / "models.json"
            exit_code = main(
                [
                    "--endpoint",
                    "http://127.0.0.1:9999",
                    "--model-id",
                    "test-model",
                    "--output",
                    str(output_path),
                ]
            )
            self.assertEqual(exit_code, 0)
            written = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(written["providers"]["llama-cpp"]["models"][0]["id"], "test-model")

    def test_minerva_job_artifacts_exist_and_align(self) -> None:
        job_yaml = (MINERVA_DIR / "job.yaml").read_text(encoding="utf-8")
        job_sh = (MINERVA_DIR / "job.sh").read_text(encoding="utf-8")
        def_file = (MINERVA_DIR / "maintenance-pi.def").read_text(encoding="utf-8")

        self.assertIn("script: job.sh", job_yaml)
        self.assertIn("image: maintenance-pi.sif", job_yaml)
        self.assertIn("configure_pi_models.py", job_sh)
        self.assertIn("experiments/pi_smoke.py", job_sh)
        self.assertIn("@earendil-works/pi-coding-agent@1.5.2", def_file)

    def test_pi_launcher_uses_pi_bin_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            scripts = root / "scripts"
            scripts.mkdir()
            launcher = scripts / "pi.sh"
            shutil.copy2(MAINTENANCE_ROOT / "scripts" / "pi.sh", launcher)
            (root / ".env").write_text(
                "TARA_MAINTENANCE_PROVIDER=dotenv-provider\n"
                "TARA_MAINTENANCE_MODEL=dotenv-model\n",
                encoding="utf-8",
            )
            stub = root / "pi-stub"
            stub.write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

            env = os.environ.copy()
            env["PI_BIN"] = str(stub)
            env["TARA_MAINTENANCE_PROVIDER"] = "llama-cpp"
            env["TARA_MAINTENANCE_MODEL"] = "qwen2.5-1.5b-instruct"

            completed = subprocess.run(
                [str(launcher), "--no-session", "--help"],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            lines = completed.stdout.splitlines()
            self.assertEqual(
                lines,
                [
                    "--approve",
                    "--provider",
                    "llama-cpp",
                    "--model",
                    "qwen2.5-1.5b-instruct",
                    "--no-session",
                    "--help",
                ],
            )


if __name__ == "__main__":
    unittest.main()
