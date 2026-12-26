import importlib.util
import json
from pathlib import Path

import pytest

from review_fixtures import make_split, tara

STAGE_PY = Path(__file__).resolve().parents[1] / "experiments" / "minerva" / "stage.py"
spec = importlib.util.spec_from_file_location("minerva_stage", STAGE_PY)
stage_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage_mod)


@pytest.fixture
def dataset(tmp_path):
    root = tmp_path / "v0"
    make_split(root, {"c-aaaaaa": tara(), "c-bbbbbb": tara("COMP-B")})
    # Ground truth beside the split, as in a real dataset: it must never be staged.
    (root / "labels").mkdir()
    (root / "labels" / "c-aaaaaa.json").write_text('{"defects": []}', "utf-8")
    (root / "manifest.json").write_text("{}", "utf-8")
    (root / "rejected.jsonl").write_text("", "utf-8")
    return root


def run_stage(tmp_path, dataset, **kw):
    args = dict(run_id="smoke-1", cases=None, with_clean=False, clean_run_id=None,
                dataset=dataset, out=tmp_path / "bundle", config=stage_mod.DEFAULT_CONFIG,
                system="bbw")
    args.update(kw)
    return stage_mod.stage(**args)


def files(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def test_stage_layout_and_run_json(tmp_path, dataset):
    run = run_stage(tmp_path, dataset, cases=["c-bbbbbb"], with_clean=True,
                    clean_text='{"clean": true}')
    out = tmp_path / "bundle"
    staged = files(out)
    assert "data/dev/cases/c-bbbbbb/tara.json" in staged
    assert not any("c-aaaaaa" in f for f in staged)  # only the selected case
    assert "data/dev/context/item-definition.json" in staged
    assert "data/clean/tara.json" in staged
    assert "configs/minerva-gemma3-27b.json" in staged
    assert "src/tara_verification/review/llm/prompts/reviewer_a.system.txt" in staged
    assert "src/tara_verification/contract/label.schema.json" in staged  # needed, not a label
    assert not any("__pycache__" in f for f in staged)
    assert json.loads((out / "run.json").read_text()) == run
    assert run["cases"] == ["c-bbbbbb"] and run["clean_run_id"] == "smoke-1-clean"
    assert run["config"] == "configs/minerva-gemma3-27b.json"


def test_stage_copies_per_case_context(tmp_path, dataset):
    case = dataset / "dev" / "cases" / "c-aaaaaa"
    (case / "item-definition.json").write_text("{}", "utf-8")
    (case / "functional-specification.txt").write_text("own", "utf-8")
    (case / "notes.txt").write_text("not staged", "utf-8")
    run_stage(tmp_path, dataset)
    staged = files(tmp_path / "bundle")
    assert "data/dev/cases/c-aaaaaa/item-definition.json" in staged
    assert "data/dev/cases/c-aaaaaa/functional-specification.txt" in staged
    assert "data/dev/cases/c-aaaaaa/notes.txt" not in staged
    assert "data/dev/cases/c-bbbbbb/item-definition.json" not in staged


def test_stage_refuses_with_clean_when_the_dataset_has_a_clean_case(tmp_path, dataset):
    (dataset / "manifest.json").write_text(
        json.dumps({"clean_cases": [{"case_id": "c-aaaaaa"}]}), "utf-8")
    with pytest.raises(stage_mod.StageError, match="drop --with-clean"):
        run_stage(tmp_path, dataset, with_clean=True, clean_text="{}")
    assert run_stage(tmp_path, dataset)["cases"] == ["c-aaaaaa", "c-bbbbbb"]


def test_stage_defaults_to_all_cases_without_clean(tmp_path, dataset):
    run = run_stage(tmp_path, dataset)
    assert run["cases"] == ["c-aaaaaa", "c-bbbbbb"]
    assert run["with_clean"] is False and run["clean_run_id"] is None
    assert not (tmp_path / "bundle/data/clean").exists()


def test_stage_never_contains_ground_truth(tmp_path, dataset):
    run_stage(tmp_path, dataset, with_clean=True, clean_text="{}")
    out = tmp_path / "bundle"
    assert stage_mod.bundle_problems(out) == []
    for f in files(out):
        assert "labels" not in Path(f).parts
        assert Path(f).name not in ("manifest.json", "rejected.jsonl")


@pytest.mark.parametrize("plant, message", [
    ("data/labels/c-aaaaaa.json", "labels directory"),
    ("data/manifest.json", "forbidden file"),
    ("rejected.jsonl", "forbidden file"),
    ("data/dev/cases/c-aaaaaa/label.json", "top-level 'defects'"),
    ("source/a-run/eval/metrics.json", "forbidden file"),
    ("source/a-run/eval/report.md", "forbidden file"),
])
def test_bundle_check_catches_leaks(tmp_path, plant, message):
    path = tmp_path / plant
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"defects": []}', "utf-8")
    problems = stage_mod.bundle_problems(tmp_path)
    assert any(message in p for p in problems)


def test_failed_check_removes_the_bundle(tmp_path, dataset, monkeypatch):
    monkeypatch.setattr(stage_mod, "bundle_problems", lambda root: ["planted"])
    with pytest.raises(stage_mod.StageError, match="label check"):
        run_stage(tmp_path, dataset)
    assert not (tmp_path / "bundle").exists()


@pytest.mark.parametrize("kw, message", [
    ({"cases": ["c-ffffff"]}, "unknown dev case"),
    ({"cases": ["c-aaaaaa", "c-aaaaaa"]}, "duplicate"),
    ({"run_id": "../escape"}, "bad run ID"),
])
def test_stage_rejects_bad_arguments(tmp_path, dataset, kw, message):
    with pytest.raises(stage_mod.StageError, match=message):
        run_stage(tmp_path, dataset, **kw)


def test_minerva_config_matches_job_alias():
    from tara_verification.review.llm.client import load_config
    config, raw = load_config(stage_mod.DEFAULT_CONFIG, base_url="http://127.0.0.1:1/v1")
    job = (STAGE_PY.parent / "job.sh").read_text()
    assert f"model_alias={config.model} " in job
    assert f"ctx_size={config.context_tokens}" in job
    assert (config.temperature, config.seed, config.max_tokens) == (0, 295, 4096)
    assert config.response_format == "json_schema" and raw["base_url"] is None
    for arg in ("--parallel 1", "--repeat-penalty 1.0", "--jinja", "--gpu-layers 99"):
        assert arg in job
    assert "#SBATCH --partition=long" in job and "#SBATCH --gres=gpu:L40s:1" in job


def _manifest(dataset, rev, tara_sha):
    from tara_verification.injection.load import input_paths
    (dataset / "manifest.json").write_text(json.dumps({"inputs": {
        "system": "bbw", "rev": rev,
        "files": {input_paths("bbw")["tara"]: tara_sha}}}), "utf-8")


def test_clean_export_uses_the_dataset_baseline(tmp_path, dataset):
    """A dataset generated at 5ed3ae1 gets the 5ed3ae1 baseline, not the
    current default one."""
    from tara_verification.evaluation.baseline import canonical_baseline
    from tara_verification.injection.load import BASELINE_REV, PINNED_SHA256, REV_5ED3AE1
    assert BASELINE_REV != REV_5ED3AE1
    _manifest(dataset, "5ed3ae1", PINNED_SHA256[REV_5ED3AE1]["bbw"]["tara"])
    want, _ = canonical_baseline(stage_mod.REPO, "bbw", REV_5ED3AE1)
    assert stage_mod.export_clean("bbw", dataset) == want


def test_clean_export_refuses_a_hash_mismatch(tmp_path, dataset):
    from tara_verification.injection.load import PINNED_SHA256, REV_5ED3AE1
    _manifest(dataset, None, PINNED_SHA256[REV_5ED3AE1]["bbw"]["tara"])  # working tree
    with pytest.raises(stage_mod.StageError, match="generated from"):
        run_stage(tmp_path, dataset, with_clean=True)
    assert not (tmp_path / "bundle").exists()


def test_clean_export_needs_a_manifest(tmp_path, dataset):
    with pytest.raises(stage_mod.StageError, match="cannot read"):
        run_stage(tmp_path, dataset, with_clean=True)


# ---------------------------------------------------------------- test split

@pytest.fixture
def frozen(tmp_path, dataset, monkeypatch):
    """The dataset with a test split, and a manifest as v1 has it."""
    import hashlib
    import shutil
    from tara_verification.injection.write import file_hashes
    shutil.copytree(dataset / "dev", dataset / "test")
    cfg = stage_mod.VERIFICATION / "configs" / "dataset-v1.json"
    (dataset / "manifest.json").write_text(json.dumps({
        "files": file_hashes(dataset), "code": {"commit": "x", "dirty": False},
        "inputs": {"bbw": {"tag": "baseline-v1"}},
        "config": {"file": cfg.name, "sha256": hashlib.sha256(cfg.read_bytes()).hexdigest()},
    }), "utf-8")
    # A tmp directory is not in the repository; the git checks are tested apart.
    monkeypatch.setattr(stage_mod, "git", lambda *a: "x" if a[0] == "ls-files" else "")
    return dataset


def test_dev_is_the_default_split(tmp_path, dataset):
    assert run_stage(tmp_path, dataset)["split"] == "dev"


def test_the_test_split_of_a_frozen_dataset(tmp_path, frozen):
    run = run_stage(tmp_path, frozen, split_name="test", cases=["c-bbbbbb"])
    staged = files(tmp_path / "bundle")
    assert "data/test/cases/c-bbbbbb/tara.json" in staged
    assert not any(f.startswith("data/dev") for f in staged)
    assert run["split"] == "test" and len(run["dataset_manifest_sha256"]) == 64


@pytest.mark.parametrize("change, message", [
    (lambda d: (d / "test" / "cases" / "c-aaaaaa" / "tara.json").write_text("{}"), "changed"),
    (lambda d: (d / "labels" / "c-aaaaaa.json").unlink(), "missing"),
    (lambda d: (d / "test" / "extra.txt").write_text("x"), "not in the manifest"),
    (lambda d: (d / "manifest.json").write_text("{}"), "records no file hashes"),
    (lambda d: edit_manifest(d, lambda m: m["code"].update(dirty=True)), "local changes"),
    (lambda d: edit_manifest(d, lambda m: m["inputs"]["bbw"].update(tag=None)), "no baseline tag"),
    (lambda d: edit_manifest(d, lambda m: m["config"].update(sha256="0")), "configuration differs"),
])
def test_the_test_split_needs_matching_hashes(tmp_path, frozen, change, message):
    change(frozen)
    with pytest.raises(stage_mod.StageError, match=message):
        run_stage(tmp_path, frozen, split_name="test")
    assert not (tmp_path / "bundle").exists()


def edit_manifest(dataset, change):
    m = json.loads((dataset / "manifest.json").read_text())
    change(m)
    (dataset / "manifest.json").write_text(json.dumps(m))


@pytest.mark.parametrize("git, message", [
    (lambda *a: "", "is not committed"),
    (lambda *a: "x", "has local changes"),
    (lambda *a: None if a[0] == "status" else "x", "has local changes"),
    # Everything committed and clean but the model config.
    (lambda *a: "x" if a[0] == "ls-files" and a[-1].endswith("manifest.json") else "",
     "minerva-gemma3-27b.json is not committed"),
])
def test_the_test_split_needs_committed_data_and_code(tmp_path, frozen, monkeypatch, git, message):
    monkeypatch.setattr(stage_mod, "git", git)
    with pytest.raises(stage_mod.StageError, match=message):
        run_stage(tmp_path, frozen, split_name="test")


def test_the_test_split_refuses_with_clean_and_unknown_splits(tmp_path, frozen):
    with pytest.raises(stage_mod.StageError, match="dev split only"):
        run_stage(tmp_path, frozen, split_name="test", with_clean=True, clean_text="{}")
    with pytest.raises(stage_mod.StageError, match="unknown split"):
        run_stage(tmp_path, frozen, split_name="labels")


def test_job_reads_the_split_from_run_json():
    job = (STAGE_PY.parent / "job.sh").read_text()
    assert '--split-dir "input/data/$split"' in job and "input/data/dev" not in job


# ---------------------------------------------------------------- prompt version and reviewer B

def test_stage_records_the_prompt_version_of_reviewer_a(tmp_path, dataset):
    run = run_stage(tmp_path, dataset)
    assert (run["reviewer"], run["prompt_version"], run["source_run"]) == ("a", "v1", None)
    run = run_stage(tmp_path, dataset, prompt_version="v2")
    assert run["prompt_version"] == "v2"
    assert "src/tara_verification/review/llm/prompts/reviewer_a.v2.system.txt" in \
        files(tmp_path / "bundle")
    with pytest.raises(stage_mod.StageError, match="unknown prompt version"):
        run_stage(tmp_path, dataset, prompt_version="v9")


def a_run(root, dataset, run_id="a-run", **config_extra):
    """A reviewer A run directory beside its evaluation output, as on the laptop."""
    import hashlib
    run = root / run_id
    cases = ["c-aaaaaa", "c-bbbbbb"]
    hashes = {f"cases/{c}/tara.json": hashlib.sha256(
        (dataset / "dev" / "cases" / c / "tara.json").read_bytes()).hexdigest() for c in cases}
    run.mkdir(parents=True)
    (run / "config.json").write_text(json.dumps(
        {"run_id": run_id, "reviewer": "llm_a", "cases": cases, "input_hashes": hashes,
         **config_extra}), "utf-8")
    (run / "summary.json").write_text("{}", "utf-8")
    (run / "postfilter.json").write_text("{}", "utf-8")
    (run / "prompt").mkdir()
    (run / "prompt" / "reviewer_a.system.txt").write_text("SYS", "utf-8")
    for c in cases:
        d = run / "cases" / c
        d.mkdir(parents=True)
        for name in ("findings.json", "evidence.json", "status.json", "request.json",
                     "response.json"):
            (d / name).write_text('{"case_id": "%s"}' % c, "utf-8")
    (run / "eval").mkdir()
    (run / "eval" / "metrics.json").write_text('{"defects": []}', "utf-8")
    (run / "eval" / "report.md").write_text("# report", "utf-8")
    return run


B_CONFIG = stage_mod.VERIFICATION / "configs" / "minerva-gemma3-27b-b.json"


def test_stage_reviewer_b_copies_only_the_whitelist(tmp_path, dataset):
    source = a_run(tmp_path / "runs", dataset)
    run = run_stage(tmp_path, dataset, run_id="b-1", source_run=source, config=B_CONFIG)
    out = tmp_path / "bundle"
    assert (run["reviewer"], run["source_run_id"], run["source_run"]) == \
        ("b", "a-run", "source/a-run")
    assert run["prompt_version"] == "v1" and run["with_clean"] is False
    assert run["cases"] == ["c-aaaaaa", "c-bbbbbb"]
    assert run["config"] == "configs/minerva-gemma3-27b-b.json"
    staged = [f for f in files(out) if f.startswith("source/")]
    assert staged == ["source/a-run/cases/c-aaaaaa/evidence.json",
                      "source/a-run/cases/c-aaaaaa/findings.json",
                      "source/a-run/cases/c-aaaaaa/status.json",
                      "source/a-run/cases/c-bbbbbb/evidence.json",
                      "source/a-run/cases/c-bbbbbb/findings.json",
                      "source/a-run/cases/c-bbbbbb/status.json",
                      "source/a-run/config.json"]
    assert stage_mod.bundle_problems(out) == []


def test_stage_reviewer_b_refuses_labels_and_evaluation_output(tmp_path, dataset, monkeypatch):
    under_labels = a_run(tmp_path / "labels", dataset)
    with pytest.raises(stage_mod.StageError, match="labels"):
        run_stage(tmp_path, dataset, source_run=under_labels, config=B_CONFIG)
    # Should a whitelisted file ever be evaluation output, the bundle check removes it all.
    source = a_run(tmp_path / "runs", dataset)
    monkeypatch.setattr(stage_mod, "SOURCE_RUN_FILES", ("config.json", "eval/metrics.json"))
    with pytest.raises(stage_mod.StageError, match="metrics.json"):
        run_stage(tmp_path, dataset, source_run=source, config=B_CONFIG)
    assert not (tmp_path / "bundle").exists()


@pytest.mark.parametrize("change, kw, message", [
    ("tara", {}, "differs from the one the source run reviewed"),
    (None, {"cases": ["c-aaaaaa"]}, "source run's cases"),
    (None, {"with_clean": True, "clean_text": "{}"}, "does not take --with-clean"),
    (None, {"prompt_version": "v9"}, "unknown prompt version"),
    ("b-run", {}, "not a reviewer A or rule reviewer run"),
    ("missing", {}, "has no cases/c-aaaaaa/evidence.json"),
])
def test_stage_reviewer_b_refuses_bad_sources(tmp_path, dataset, change, kw, message):
    source = a_run(tmp_path / "runs", dataset,
                   **({"reviewer": "llm_b"} if change == "b-run" else {}))
    if change == "tara":
        (dataset / "dev" / "cases" / "c-aaaaaa" / "tara.json").write_text("{}", "utf-8")
    if change == "missing":
        (source / "cases" / "c-aaaaaa" / "evidence.json").unlink()
    with pytest.raises(stage_mod.StageError, match=message):
        run_stage(tmp_path, dataset, source_run=source, config=B_CONFIG, **kw)


def test_stage_reviewer_b_prompt_version_and_rule_run(tmp_path, dataset):
    source = a_run(tmp_path / "runs", dataset, run_id="rules-run", reviewer="rules")
    run = run_stage(tmp_path, dataset, source_run=source, config=B_CONFIG, prompt_version="v2")
    assert (run["reviewer"], run["prompt_version"], run["source_run_id"]) == \
        ("b", "v2", "rules-run")
    staged = {f.split("/")[-1] for f in files(tmp_path / "bundle") if f.startswith("source/")}
    assert staged == {"config.json", "findings.json", "evidence.json", "status.json"}


def test_stage_knows_the_prompt_versions_of_both_reviewers():
    from tara_verification.review.llm import reviewer_a, reviewer_b
    assert stage_mod.PROMPT_VERSIONS == tuple(reviewer_a.PROMPT_VERSIONS) \
        == tuple(reviewer_b.PROMPT_VERSIONS)


def test_b_config_differs_from_a_only_in_max_tokens_and_comment():
    a = json.loads(stage_mod.DEFAULT_CONFIG.read_text())
    b = json.loads(B_CONFIG.read_text())
    assert b["max_tokens"] == 1024
    assert {k: v for k, v in a.items() if k not in ("comment", "max_tokens")} == \
        {k: v for k, v in b.items() if k not in ("comment", "max_tokens")}


def test_job_switches_between_reviewers():
    job = (STAGE_PY.parent / "job.sh").read_text()
    assert "-m tara_verification.review.llm.verify" in job
    assert '--source-run "input/$source_run"' in job
    assert job.count('--prompt-version "$prompt_version"') == 2  # reviewers A and B
    assert "prompt_version=${prompt_version:-v1}" in job and "reviewer=${reviewer:-a}" in job
