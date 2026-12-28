"""The Minerva bundle and job of reviewer D (experiments/decomposed)."""

import json
import shutil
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


def test_runs_with_their_own_config(tmp_path):
    big = ROOT / "configs/minerva-qwen3.6-35b-a3b-d-b8192.json"
    runs = {"d-a": RUNS["d-v1"], "d-b": RUNS["d-v1"]}
    run = build(tmp_path, runs=runs, run_configs={"d-b": big})
    assert run["run_configs"] == [f"configs/{CONFIG.name}", f"configs/{big.name}"]
    out = tmp_path / "bundle"
    for run_id, config, budget in (("d-a", CONFIG, 4096), ("d-b", big, 8192)):
        doc = json.loads((out / "runs" / run_id / "requests.json").read_text())
        assert doc["model_config_sha256"] == sd._sha256(out / "configs" / config.name)
        assert {r["params"]["reasoning_budget_tokens"] for r in doc["requests"]} == {budget}


def test_run_configs_of_another_run_or_model_are_refused(tmp_path):
    for bad in ({"d-x": CONFIG}, {"d-v1": ROOT / "configs/minerva-qwen3.8-27b-b.json"}):
        with pytest.raises(sd.StageError):
            build(tmp_path, run_configs=bad)
    assert not (tmp_path / "runs").exists()


def test_runs_with_their_own_checkers(tmp_path):
    runs = {"d-r": RUNS["d-v1"], "d-c": RUNS["d-v1"]}
    own = {"d-r": {"rationale": "v1"}, "d-c": {"control": "v1"}}
    run = build(tmp_path, runs=runs, run_checkers=own)
    assert run["requests"] == {"d-r": 10, "d-c": 39}
    assert sd.stage.bundle_problems(tmp_path / "bundle") == []
    for run_id, checkers in own.items():
        doc = json.loads((tmp_path / "bundle/runs" / run_id / "requests.json").read_text())
        assert {r["checker"] for r in doc["requests"]} == set(checkers)
    with pytest.raises(sd.StageError, match="keeps the checkers"):
        build(tmp_path, runs=runs, run_checkers=own, reuse_plans=True)
    with pytest.raises(sd.StageError, match="not staged"):
        build(tmp_path, runs=runs, run_checkers={"d-x": {"control": "v1"}}, reuse_plans=True)


def test_the_job_pairs_every_run_with_its_config(tmp_path):
    """The loop of job.sh with a stub in place of python's answer command."""
    text = (EXPERIMENTS / "decomposed/job.sh").read_text("utf-8")
    helper = text[text.index("read_run() {"):text.index("assets=")]
    loop = text[text.index("shard=$(read_run shard)"):text.index("answer_end=$(stamp)")]
    (tmp_path / "input").mkdir()
    (tmp_path / "input/run.json").write_text(json.dumps({
        "shard": "1/1", "run_ids": ["r1", "r2"], "run_configs": ["configs/a", "configs/b"],
        "run_modules": ["reviewer_d", "reviewer_b_scoped"]}))
    stub = 'python3() { if [[ $1 == -m ]]; then echo "$@"; else command python3 "$@"; fi; }\n'
    r = subprocess.run(["bash", "-euc", helper + stub + "endpoint=E; rc=0\n" + loop],
                       cwd=tmp_path, capture_output=True, text=True, check=True)
    lines = r.stdout.splitlines()
    assert len(lines) == 2
    assert "input/runs/r1/requests.json --config input/configs/a" in lines[0]
    assert "llm.reviewer_d answer" in lines[0] and "llm.reviewer_b_scoped answer" in lines[1]
    assert "input/runs/r2/requests.json --config input/configs/b" in lines[1]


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


def test_one_look_covers_all_runs_of_a_call(tmp_path):
    ds = tmp_path / "x/holdout"
    shutil.copytree(RUNS["d-tune"] / "dev", ds / "dev")
    shutil.copy2(RUNS["d-tune"] / "manifest.json", ds)
    ledger = tmp_path / "ledger.json"
    ledger.write_text(json.dumps([{"look": 1, "run_id": "old"}]))
    big = ROOT / "configs/minerva-qwen3.6-35b-a3b-d-b8192.json"
    kw = {"runs": {"h-a": ds, "h-b": ds}, "run_configs": {"h-b": big}, "holdout_look": 2}
    with pytest.raises(sd.StageError, match="is not holdout"):
        build(tmp_path, runs={"h-a": RUNS["d-tune"]}, holdout_look=2)
    with pytest.raises(sd.ReviewerError, match="each named once"):
        build(tmp_path, **kw, look_runs=["h-a"])
    assert len(json.loads(ledger.read_text())) == 1
    build(tmp_path, **kw, look_runs=["gemma-a"])
    entry = json.loads(ledger.read_text())[1]
    assert (entry["look"], entry["run_ids"], entry["planned"]) == (
        2, ["h-a", "h-b", "gemma-a"], ["h-a", "h-b"])
    for run in ("h-a", "h-b"):
        assert json.loads((tmp_path / f"runs/{run}/config.json").read_text())["holdout_look"] == 2
    with pytest.raises(sd.ReviewerError, match="used up"):
        build(tmp_path, runs={"h-c": ds}, holdout_look=2)
    shutil.rmtree(tmp_path / "runs/h-a")  # a planned run cannot be planned again
    with pytest.raises(sd.ReviewerError, match="used up"):
        sd.plan_run(split_dir=ds / "dev", config_path=CONFIG, run_dir=tmp_path / "runs/h-a",
                    checkers={"feasibility": "v1"}, holdout_look=2, ledger=ledger)
    with pytest.raises(sd.StageError, match="--look-run needs"):
        build(tmp_path, look_runs=["x"])
