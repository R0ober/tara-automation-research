"""The ablation of step 11 (experiments/ablation/), with a fake client and dev cases."""

import json
import re
import shutil
import sys
from pathlib import Path

import pytest

from tara_verification.review.llm.client import FakeClient
from tara_verification.review.llm.postfilter import main as postfilter
from tara_verification.review.hybrid import main as hybrid
from tara_verification.review.rules.__main__ import main as rules

ROOT = Path(__file__).resolve().parents[1]
ABL = ROOT / "experiments/ablation"
sys.path.insert(0, str(ABL))

import compare  # noqa: E402
import run_a  # noqa: E402
import stage_a  # noqa: E402

V1 = ROOT / "datasets/v1"
CASES = ["c-22c335", "c-de5c78", "c-f5314d"]


def read(path):
    return json.loads(Path(path).read_text("utf-8"))


@pytest.fixture
def ds(tmp_path):
    root = tmp_path / "data"
    for cid in CASES:
        shutil.copytree(V1 / "dev/cases" / cid, root / "dev/cases" / cid)
        (root / "labels").mkdir(exist_ok=True)
        shutil.copy2(V1 / "labels" / f"{cid}.json", root / "labels")
    if (V1 / "dev/context").is_dir():
        shutil.copytree(V1 / "dev/context", root / "dev/context")
    (root / "manifest.json").write_text("{}")
    return root


def test_the_config_differs_from_the_frozen_one_only_in_room():
    new, old = read(stage_a.CONFIG), read(ROOT / "configs/minerva-qwen3.6-35b-a3b-d-b8192.json")
    changed = {k for k in new if new[k] != old.get(k)} - {"comment"}
    assert changed == {"max_tokens", "context_tokens"} and set(new) == set(old)
    assert (new["max_tokens"], new["context_tokens"]) == (8192 + 4096, 49152)
    assert new["request_extra"]["reasoning_budget_tokens"] == 8192
    gemma = read(ROOT / "configs/minerva-gemma3-27b.json")
    for key in ("temperature", "top_p", "seed", "response_format"):
        assert new[key] == gemma[key]


def test_every_request_has_the_thinking_switch_and_the_step_10_prompt(tmp_path, ds):
    client = FakeClient({"c-22c335": ["not JSON", {"findings": []}]})
    s = run_a.review(ds / "dev", stage_a.CONFIG, tmp_path / "a", client=client)
    assert s["status_counts"]["ok"] == 3 and len(client.calls) == 4  # one retry
    extra = read(stage_a.CONFIG)["request_extra"]
    prompt = (ROOT / "src/tara_verification/review/llm/prompts/reviewer_a.system.txt").read_text()
    for call in client.calls:
        assert {k: call["params"][k] for k in extra} == extra
        assert call["params"]["max_tokens"] == 12288
        assert call["messages"][0]["content"] == prompt
    config = read(tmp_path / "a/config.json")
    assert config["prompt"]["version"] == "v1" and config["reviewer"] == "llm_a"


@pytest.mark.parametrize("path", ["v1/test", "ds/holdout/dev", "test/dev", "v1/other"])
def test_test_and_holdout_are_refused(tmp_path, path):
    with pytest.raises(run_a.ReviewerError):
        run_a.check_dev(tmp_path / path)
    with pytest.raises(run_a.ReviewerError):
        stage_a.build("x", (tmp_path / path).parent if path.endswith("dev") else tmp_path / path,
                      tmp_path / "b")
    assert not (tmp_path / "b").exists()


def test_the_bundle(tmp_path, ds):
    run = stage_a.build("abl", ds, tmp_path / "b")
    assert run == read(tmp_path / "b/run.json")
    assert (run["requests"], run["context_tokens"], run["split"]) == (3, 49152, "dev")
    assert run["model"]["alias"] == "qwen3.6-35b-a3b"
    names = {p.name for p in (tmp_path / "b").rglob("*")}
    assert "run_a.py" in names and not names & {"labels", "manifest.json"}
    # Every key that the job reads exists.
    keys = re.findall(r"\$\(read_run ([\w.]+)\)", (ABL / "job.sh").read_text())
    assert {"config", "run_id", "context_tokens", "model.sha256"} <= set(keys)
    for key in keys:
        value = run
        for part in key.split("."):
            value = value[part]
        assert value


def test_the_server_part_is_that_of_the_frozen_job():
    new, old = ((d / "job.sh").read_text() for d in (ABL, ROOT / "experiments/decomposed"))
    for part in (r"server_args=\(.*?\n\n", r"apptainer exec --nv --env.*?server_pid", r"image_source=.*"):
        assert re.search(part, new, re.S if "?" in part else 0)[0] == \
            re.search(part, old, re.S if "?" in part else 0)[0]


def test_the_chain_of_step_10_takes_the_run(tmp_path, ds):
    runs, split = tmp_path / "runs", str(ds / "dev")
    run_a.review(ds / "dev", stage_a.CONFIG, runs / "a", client=FakeClient({}))
    assert postfilter(["--run", str(runs / "a"), "--split-dir", split, "--filters", "F1,F3a",
                       "--run-id", "a-f", "--runs-dir", str(runs)]) == 0
    b = stage_a.stage.stage(run_id="b", cases=None, with_clean=False, clean_run_id=None,
                            dataset=ds, out=tmp_path / "bb", system="bbw",
                            config=ROOT / "configs/minerva-gemma3-27b-b.json",
                            prompt_version="v2", source_run=runs / "a-f")
    assert b["reviewer"] == "b" and len(b["cases"]) == 3
    assert rules(["--split", split, "--out", str(runs / "rules")]) == 0
    assert hybrid(["--rules-run", str(runs / "rules"), "--llm-run", str(runs / "a-f"),
                   "--split-dir", split, "--run-id", "h", "--runs-dir", str(runs)]) == 0
    table = compare.rows(ds, {"x": runs / "h", "y": runs / "h"})
    assert table[0] == ["", "x", "y"] and all(len(r) == 3 for r in table)
    assert any(r[0].startswith("L ") for r in table)
