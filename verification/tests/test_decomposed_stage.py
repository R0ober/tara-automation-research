"""The Minerva bundle and job of reviewer D (experiments/decomposed)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tara_verification.review.llm.answers import AnswerStore
from tara_verification.review.llm.client import Completion

EXPERIMENTS = Path(__file__).resolve().parents[1] / "experiments"
sys.path.insert(0, str(EXPERIMENTS / "decomposed"))

import stage_d as sd  # noqa: E402

ROOT = sd.VERIFICATION
CONFIG = ROOT / "configs/minerva-qwen3.6-35b-a3b-d.json"
RUNS = {"d-v1": ROOT / "datasets/v1", "d-tune": ROOT / "datasets/dev-ext/tune"}


def build(tmp_path, **kw):
    args = {"bundle_id": "b1", "model": "qwen3.6-35b-a3b", "config": CONFIG, "runs": RUNS,
            "checkers": {"feasibility": "v1"}, "out": tmp_path / "bundle",
            "runs_dir": tmp_path / "runs", "ledger": tmp_path / "ledger.json"}
    return sd.build(**{**args, **kw})


def test_bundle_holds_requests_and_code_only(tmp_path):
    run = build(tmp_path)
    out = tmp_path / "bundle"
    assert run["requests"] == run["requests_to_ask"] == {"d-v1": 36, "d-tune": 39}
    assert {p.name for p in out.iterdir()} == {"src", "configs", "runs", "run.json"}
    assert sorted(p.relative_to(out / "runs").as_posix()
                  for p in (out / "runs").rglob("*") if p.is_file()) == [
        "d-tune/requests.json", "d-v1/requests.json"]
    assert sd.stage.bundle_problems(out) == []
    config = json.loads((tmp_path / "runs/d-v1/config.json").read_text())
    assert config["dataset"]["manifest_sha256"] == sd._sha256(RUNS["d-v1"] / "manifest.json")


def test_reused_plans_carry_the_answers_already_given(tmp_path):
    build(tmp_path)
    with pytest.raises(sd.StageError, match="runs exist"):
        build(tmp_path)
    requests = json.loads((tmp_path / "runs/d-v1/requests.json").read_text())["requests"]
    AnswerStore(tmp_path / "runs/d-v1/answers").put(
        requests[0]["key"], Completion(content="x", raw={}))
    run = build(tmp_path, reuse_plans=True, shard="1/2")
    assert run["requests"] == {"d-v1": 18, "d-tune": 20}
    assert run["requests_to_ask"] == {"d-v1": 17, "d-tune": 20}
    assert (tmp_path / "bundle/runs/d-v1/answers" / f"{requests[0]['key']}.json").is_file()


@pytest.mark.parametrize("change", [
    {"model": "gemma-3-27b"}, {"model": "nothing"}, {"bundle_id": "../x"}, {"shard": "3/2"}])
def test_bad_arguments_leave_nothing_behind(tmp_path, change):
    with pytest.raises((sd.StageError, ValueError)):
        build(tmp_path, **change)
    assert not (tmp_path / "bundle").exists() and not (tmp_path / "runs").exists()


def test_job_script():
    job = EXPERIMENTS / "decomposed/job.sh"
    subprocess.run(["bash", "-n", str(job)], check=True)

    def server(path):
        text = path.read_text("utf-8")
        return text[text.index("server_args=("):text.index("server_start=$(stamp)")]
    assert server(job) == server(EXPERIMENTS / "minerva/job.sh")


def test_the_job_answers_a_bundle_with_the_staged_code(tmp_path):
    """The command of job.sh with the package of the bundle, up to the model call:
    without a server every request fails and nothing is stored."""
    build(tmp_path, runs={"d-v1": RUNS["d-v1"]})
    out = tmp_path / "bundle"
    doc = json.loads((out / "runs/d-v1/requests.json").read_text())
    doc["requests"] = doc["requests"][:1]
    (out / "runs/d-v1/requests.json").write_text(json.dumps(doc))
    r = subprocess.run(
        [sys.executable, "-m", "tara_verification.review.llm.reviewer_d", "answer",
         "--requests", str(out / "runs/d-v1/requests.json"),
         "--config", str(out / "configs" / CONFIG.name), "--answers", str(tmp_path / "a"),
         "--base-url", "http://127.0.0.1:9/v1", "--shard", "1/1"],
        env={"PYTHONPATH": str(out / "src"), "PATH": ""}, cwd=tmp_path,
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "1 request(s) without an answer" in r.stderr
    assert not list(tmp_path.glob("a/*.json"))
