"""Minerva staging for the cross-check annotators (experiments/minerva/annotate)."""

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from review_fixtures import make_split, tara
from tara_verification.review.llm.reviewer_a import load_runtime_info

MINERVA = Path(__file__).resolve().parents[1] / "experiments" / "minerva"
spec = importlib.util.spec_from_file_location("minerva_stage_annotate",
                                              MINERVA / "annotate" / "stage_annotate.py")
sa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sa)


def own_context(case_dir: Path) -> None:
    (case_dir / "item-definition.json").write_text('{"item": 1}', "utf-8")
    (case_dir / "functional-specification.txt").write_text("spec", "utf-8")


@pytest.fixture
def dataset(tmp_path):
    root = tmp_path / "v1"
    make_split(root, {"c-aaaaaa": tara(), "c-bbbbbb": tara("COMP-B")})
    for cid in ("c-aaaaaa", "c-bbbbbb"):
        own_context(root / "dev" / "cases" / cid)
    (root / "labels").mkdir()
    (root / "labels" / "c-aaaaaa.json").write_text('{"defects": []}', "utf-8")
    (root / "manifest.json").write_text("{}", "utf-8")
    return root


@pytest.fixture
def bundle(tmp_path):
    root = tmp_path / "crosscheck-input"
    case = root / "cases" / "c-cccccc"
    case.mkdir(parents=True)
    (case / "tara.json").write_text(json.dumps(tara()), "utf-8")
    own_context(case)
    return root


def files(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def test_smoke_stage_layout_and_run_json(tmp_path, dataset):
    out = tmp_path / "input"
    run = sa.stage(annotator="qwen", run_id="qwen-smoke-1", out=out, dataset=dataset,
                   cases=["c-bbbbbb"])
    staged = files(out)
    assert {"bundle/cases/c-bbbbbb/tara.json", "bundle/cases/c-bbbbbb/item-definition.json",
            "bundle/cases/c-bbbbbb/functional-specification.txt", "annotate.sh",
            "configs/annotator-qwen2.5-14b.json", "run.json"} <= set(staged)
    assert "src/tara_verification/crosscheck/prompts/annotator.system.txt" in staged
    assert not any("c-aaaaaa" in f or "labels" in f or "manifest" in f for f in staged)
    assert json.loads((out / "run.json").read_text()) == run
    assert run["kind"] == "smoke" and run["cases"] == ["c-bbbbbb"]
    assert run["model"]["alias"] == "qwen2.5-14b-instruct" and run["server_extra_args"] == []


def test_bundle_stage_takes_every_case_and_kv_q8(tmp_path, bundle):
    run = sa.stage(annotator="mistral", run_id="mistral-1", out=tmp_path / "input",
                   bundle=bundle, kv_q8=True)
    assert run["kind"] == "crosscheck" and run["cases"] == ["c-cccccc"]
    assert run["server_extra_args"] == ["-fa", "on", "-ctk", "q8_0", "-ctv", "q8_0"]


@pytest.mark.parametrize("kw, message", [
    ({}, "either --bundle or --dataset"),
    ({"dataset": True}, "needs --cases"),
    ({"dataset": True, "cases": ["c-zzzzzz"]}, "unknown case IDs"),
    ({"bundle": True, "cases": ["c-cccccc"]}, "goes with --dataset"),
    ({"bundle": True, "annotator": "gemma"}, "unknown annotator"),
    ({"bundle": True, "run_id": "../x"}, "bad run ID"),
])
def test_stage_refuses(tmp_path, dataset, bundle, kw, message):
    args = {"annotator": "qwen", "run_id": "r1", "out": tmp_path / "input"}
    if kw.pop("dataset", False):
        args["dataset"] = dataset
    if kw.pop("bundle", False):
        args["bundle"] = bundle
    args.update(kw)
    with pytest.raises(sa.StageError, match=message):
        sa.stage(**args)
    assert not (tmp_path / "input").exists()


def test_case_without_own_context_is_refused(tmp_path, bundle):
    (bundle / "cases" / "c-cccccc" / "item-definition.json").unlink()
    with pytest.raises(sa.StageError, match="lacks"):
        sa.stage(annotator="qwen", run_id="r1", out=tmp_path / "input", bundle=bundle)


@pytest.mark.parametrize("leak", ['{"defects": []}', '{"patch_id": "p1"}'])
def test_leaked_label_or_patch_removes_the_bundle(tmp_path, bundle, leak):
    (bundle / "cases" / "c-cccccc" / "tara.json").write_text(leak, "utf-8")
    with pytest.raises(sa.StageError, match="label check"):
        sa.stage(annotator="qwen", run_id="r1", out=tmp_path / "input", bundle=bundle)
    assert not (tmp_path / "input").exists()


def test_annotators_match_configs_and_prepare_job():
    """Every pinned file of annotators.json is fetched by the prepare job with
    the same revision and SHA-256, and each alias is its config's model."""
    prepare = (MINERVA / "prepare-annotators" / "job.sh").read_text("utf-8")
    prepare = re.sub(r"\\\n\s*", " ", prepare)
    variables = dict(re.findall(r"^(\w+)=(\S+)$", prepare, re.M))
    fetched = set()
    for line in prepare.splitlines():
        if line.startswith("fetch_weights "):
            _, repo, rev, name, sha = line.split()
            fetched.add((repo, variables.get(rev.strip('"$'), rev), name, sha))
    pinned = {(m["repo"], m["revision"], f["name"], f["sha256"])
              for m in sa.annotators().values() for f in m["files"]}
    assert pinned == fetched
    for m in sa.annotators().values():
        config = json.loads((sa.CONFIGS / m["config"]).read_text("utf-8"))
        assert config["model"] == m["alias"]


@pytest.mark.parametrize("script", ["annotate/annotate.sh", "annotate/job.sh",
                                    "annotate/job-l40s.sh", "prepare-annotators/job.sh"])
def test_job_scripts_parse(script):
    subprocess.run(["bash", "-n", str(MINERVA / script)], check=True)


def test_runtime_json_is_accepted_by_annotate(tmp_path):
    """The runtime.json that annotate.sh writes passes the check of
    "crosscheck annotate --runtime-info", for a split and a single-file model."""
    body = (MINERVA / "annotate" / "annotate.sh").read_text("utf-8")
    script = re.search(r"<<'PY'\n(.*?)\nPY\n", body, re.S).group(1)
    for name in ("qwen", "mistral"):
        model = sa.annotators()[name]
        work = tmp_path / name
        (work / "input").mkdir(parents=True)
        (work / "output").mkdir()
        (work / "input" / "run.json").write_text(json.dumps({"model": model}), "utf-8")
        (work / "output" / "gpu.csv").write_text(
            "index, name, memory.total [MiB], driver_version, uuid\n0, NVIDIA L4, 23034 MiB, 550, GPU-1\n")
        (work / "output" / "gpu-apps.csv").write_text("gpu_uuid, pid, process_name, used_memory\n")
        (work / "output" / "server-props.json").write_text("{}")
        env = {"model_repo": model["repo"], "model_revision": model["revision"],
               "image_file": "llama.sif", "image_source": "docker://x", "image_sha": "ab" * 32,
               "server_start": "t0", "server_ready": "t1", "load_seconds": "30", "gpu_index": "0",
               "PATH": "/usr/bin:/bin"}
        out = subprocess.run([sys.executable, "-", "--model", "/models/m.gguf"], input=script,
                             cwd=work, env=env, capture_output=True, text=True, check=True)
        (work / "runtime.json").write_text(out.stdout, "utf-8")
        runtime = load_runtime_info(work / "runtime.json")
        first = model["files"][0]
        assert runtime["model"]["file"] == f'{model["revision"]}-{first["name"]}'
        assert runtime["model"]["sha256"] == first["sha256"]
        assert len(runtime["model"]["files"]) == len(model["files"])
