"""The Qwen weights of the focused probe: one set of pins in two files."""

import json
import re
import subprocess
from pathlib import Path

EXPERIMENTS = Path(__file__).resolve().parents[1] / "experiments"
JOB = EXPERIMENTS / "minerva" / "prepare-qwen" / "job.sh"


def test_download_job_uses_the_pins_of_models_json():
    models = json.loads((EXPERIMENTS / "probe" / "models.json").read_text("utf-8"))
    pins = {(m["repo"], m["revision"], m["file"], m["sha256"])
            for k, m in models.items() if k != "comment"}
    calls = re.findall(r"^fetch_weights (\S+) (\S+) \\\n\s+(\S+) ([0-9a-f]{64})$",
                       JOB.read_text("utf-8"), re.MULTILINE)
    assert set(calls) == pins
    assert len(calls) == len(pins) == 2
    assert all(re.fullmatch(r"[0-9a-f]{40}", rev) for _, rev, _, _ in calls)


def test_download_job_is_valid_bash():
    subprocess.run(["bash", "-n", str(JOB)], check=True)
