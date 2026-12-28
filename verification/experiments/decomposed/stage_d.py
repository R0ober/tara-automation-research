"""Plan reviewer D runs and build their Minerva upload bundle.

    python verification/experiments/decomposed/stage_d.py --bundle-id ID --model MODEL \
        --config CONFIG --run RUN_ID=DATASET [--run ...] [--checkers feasibility=v1] \
        [--shard i/n] [--holdout-look N] [--reuse-plans] [--run-config RUN_ID=CONFIG ...] \
        [--run-checkers RUN_ID=CHECKERS ...] [--look-run RUN_ID ...] [--test-config T3]

DATASET is a dataset root; its dev split (test with --test-config) is planned (reviewer_d.plan_run) into
verification/runs/decomposed/<run_id>/, which stays on the laptop. The bundle
in verification/build/<bundle-id>/ holds the reviewer package, the model
config, run.json and, per run, requests.json: messages, parameters and keys,
no case IDs and no labels. It passes the label check of stage.py.

--run-config gives one run another config than --config, for example another
thinking budget. All configs of a bundle need the same model and context size,
because one server answers them. The job answers the runs in the given order.

--run-checkers gives one run other checkers than --checkers, for example
RUN_ID=control=v1, so that each checker can have a run of its own.

--holdout-look registers one look for all planned runs of this call. --look-run
names further runs of the same look that are not planned here (reviewer B, or
the Gemma runs, whose stage.py has no holdout check), so that the ledger
lists them.

--test-config T3 plans the test split instead of dev. The dataset must be frozen
and the code committed, as stage.py demands for test, and the checkers and
configs must be those of test-configs.md. The call registers T3 with its runs
in the test ledger (split_ledger.py), which works once; --look-run names the
run of reviewer B.

--reuse-plans stages runs that are planned already: for another shard, to
continue an interrupted job, or for reviewer B, whose runs are planned by
reviewer_b_scoped.py. Answers that are in the run directory are put into the
bundle, so the job does not ask for them again.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFICATION = HERE.parents[1]
sys.path.insert(0, str(VERIFICATION / "src"))

from tara_verification.review.llm.answers import shard_of  # noqa: E402
from tara_verification.review.llm.client import ConfigError  # noqa: E402
from tara_verification.review.llm.reviewer_a import ReviewerError  # noqa: E402
from tara_verification.review.llm.reviewer_d import (  # noqa: E402
    DEFAULT_LEDGER, parse_checkers, plan_run, register_look)
from tara_verification.review.llm.split_ledger import (  # noqa: E402
    DEFAULT_TEST_LEDGER, register_test)
from tara_verification.review.run_record import utc_now, write_json  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "minerva_stage", HERE.parent / "minerva" / "stage.py")
stage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stage)

# The module whose answer command the job runs, by the reviewer of the plan.
MODULES = {"llm_d": "reviewer_d", "llm_b_scoped": "reviewer_b_scoped"}
MODELS = HERE.parent / "probe" / "models.json"
RUNS = VERIFICATION / "runs" / "decomposed"
# Checker: prompt version and model config of T3 (docs/experiments/test-configs.md).
T3 = {"feasibility": ("v3", "minerva-qwen3.6-35b-a3b-d.json"),
      "claim": ("v2", "minerva-qwen3.6-35b-a3b-d-b8192.json"),
      "rationale": ("v1", "minerva-qwen3.6-35b-a3b-d-b8192.json"),
      "control": ("v1", "minerva-qwen3.6-35b-a3b-d-b8192.json")}


class StageError(Exception):
    pass


def _json(path: Path):
    return json.loads(Path(path).read_text("utf-8"))


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def test_problems(dataset: Path, configs: list[Path]) -> list[str]:
    """Why test cannot be staged: the checks of stage.py, and the staging scripts."""
    problems = stage.frozen_problems(Path(dataset))
    for c in configs:
        problems += [p for p in stage.code_problems(Path(c)) if p not in problems]
    if stage._changed("verification/experiments"):
        problems.append("verification/experiments has local changes")
    return problems


def build(*, bundle_id: str, model: str, config: Path, runs: dict[str, Path],
          checkers: dict[str, str], out: Path, runs_dir: Path = RUNS, shard: str = "1/1",
          holdout_look: int | None = None, reuse_plans: bool = False,
          ledger: Path = DEFAULT_LEDGER, run_configs: dict[str, Path] | None = None,
          run_checkers: dict[str, dict[str, str]] | None = None,
          look_runs: list[str] = (), test_config: str | None = None,
          test_ledger: Path = DEFAULT_TEST_LEDGER) -> dict:
    for name in (bundle_id, *runs, *look_runs):
        if not stage.RUN_ID_RE.match(name):
            raise StageError(f"bad ID {name!r}")
    models = _json(MODELS)
    if model not in models or model == "comment":
        raise StageError(f"unknown model {model!r}")
    if set(run_configs or {}) - set(runs):
        raise StageError("--run-config names a run that is not staged")
    if set(run_checkers or {}) - set(runs):
        raise StageError("--run-checkers names a run that is not staged")
    if run_checkers and reuse_plans:
        raise StageError("--reuse-plans keeps the checkers of the plans; drop --run-checkers")
    configs = {r: Path((run_configs or {}).get(r, config)) for r in runs}
    if len({c.name for c in configs.values()}) != len(set(configs.values())):
        raise StageError("two configs have the same file name")
    for c in configs.values():
        if _json(c).get("model") != models[model]["alias"]:
            raise StageError(f"{c} is not a config of {model}")
    if len({_json(c)["context_tokens"] for c in configs.values()}) > 1:
        raise StageError("the configs have different context sizes")
    if look_runs and ((holdout_look is None and test_config is None) or reuse_plans):
        raise StageError("--look-run needs --holdout-look or --test-config, and new plans")
    if test_config is not None:
        if test_config != "T3" or holdout_look is not None or reuse_plans or shard != "1/1":
            raise StageError("--test-config is T3, without a look, --reuse-plans or a shard; "
                             "shards are staged from the plans with --reuse-plans")
        used = [(n, (v, configs[r].name)) for r in runs
                for n, v in (run_checkers or {}).get(r, checkers).items()]
        if sorted(used) != sorted(T3.items()):
            raise StageError("the checkers or configs differ from T3 in test-configs.md")
        problems = [p for d in set(runs.values())
                    for p in test_problems(d, list(set(configs.values())))]
        if problems:
            raise StageError("test is staged only from a frozen dataset and committed code:\n  "
                             + "\n  ".join(problems[:20]))
    shard_of([], shard)  # refuses a malformed shard
    if not reuse_plans:
        taken = [r for r in runs if (runs_dir / r).exists()]
        if taken:
            raise StageError(f"runs exist: {taken}; use new run IDs or --reuse-plans")
        if holdout_look is not None:
            for dataset in runs.values():
                if "holdout" not in {p.lower() for p in Path(dataset).resolve().parts}:
                    raise StageError(f"{dataset} is not holdout; drop --holdout-look")
            register_look(holdout_look, [*runs, *look_runs], ledger)
        if test_config is not None:
            register_test(test_config, [*runs, *look_runs], test_ledger)
        for run_id, dataset in runs.items():
            plan_run(split_dir=Path(dataset) / ("test" if test_config else "dev"), config_path=configs[run_id],
                     run_dir=runs_dir / run_id,
                     checkers=(run_checkers or {}).get(run_id, checkers),
                     holdout_look=holdout_look,
                     ledger=ledger, test_config=test_config, test_ledger=test_ledger,
                     dataset_manifest_sha256=_sha256(Path(dataset) / "manifest.json"))
    counts, missing = {}, {}
    if out.exists():
        shutil.rmtree(out)
    try:
        shutil.copytree(stage.PACKAGE, out / "src" / "tara_verification",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (out / "configs").mkdir()
        for c in set(configs.values()):
            shutil.copy2(c, out / "configs" / c.name)
        for run_id in runs:
            doc = _json(runs_dir / run_id / "requests.json")
            if doc["model_config_sha256"] != _sha256(configs[run_id]):
                raise StageError(f"{run_id} was planned with another config")
            (out / "runs" / run_id).mkdir(parents=True)
            shutil.copy2(runs_dir / run_id / "requests.json", out / "runs" / run_id)
            stored = runs_dir / run_id / "answers"
            if stored.is_dir():
                shutil.copytree(stored, out / "runs" / run_id / "answers")
            mine = shard_of(doc["requests"], shard)
            counts[run_id] = len(mine)
            missing[run_id] = sum(not (stored / f"{r['key']}.json").exists() for r in mine)
        run = {"bundle_id": bundle_id, "model": models[model],
               "context_tokens": _json(next(iter(configs.values())))["context_tokens"],
               "run_ids": list(runs),
               "run_configs": [f"configs/{configs[r].name}" for r in runs],
               "run_modules": [MODULES[_json(runs_dir / r / "config.json")["reviewer"]]
                               for r in runs],
               "config_sha256": {c.name: _sha256(c) for c in configs.values()},
               "shard": shard, "requests": counts,
               "requests_to_ask": missing,
               "code": {"commit": stage.git("rev-parse", "HEAD"),
                        "dirty": bool(stage.git("status", "--porcelain", "--",
                                                "verification/src", "verification/configs",
                                                "verification/experiments/decomposed"))},
               "staged_at": utc_now()}
        write_json(out / "run.json", run)
        problems = stage.bundle_problems(out)
        if problems:
            raise StageError("the bundle failed the label check:\n  " + "\n  ".join(problems))
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    return run


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bundle-id", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--run", required=True, action="append", metavar="RUN_ID=DATASET")
    p.add_argument("--run-config", action="append", default=[], metavar="RUN_ID=CONFIG")
    p.add_argument("--run-checkers", action="append", default=[], metavar="RUN_ID=CHECKERS")
    p.add_argument("--checkers", default="feasibility=v1")
    p.add_argument("--shard", default="1/1")
    p.add_argument("--holdout-look", type=int)
    p.add_argument("--look-run", action="append", default=[], metavar="RUN_ID")
    p.add_argument("--test-config")
    p.add_argument("--reuse-plans", action="store_true")
    a = p.parse_args(argv)
    try:
        runs = dict(r.split("=", 1) for r in a.run)
        run = build(bundle_id=a.bundle_id, model=a.model, config=a.config.resolve(),
                    runs={k: Path(v) for k, v in runs.items()},
                    checkers=parse_checkers(a.checkers),
                    out=VERIFICATION / "build" / a.bundle_id, shard=a.shard,
                    holdout_look=a.holdout_look, reuse_plans=a.reuse_plans,
                    look_runs=a.look_run, test_config=a.test_config,
                    run_configs={k: Path(v).resolve() for k, v in
                                 (r.split("=", 1) for r in a.run_config)},
                    run_checkers={k: parse_checkers(v) for k, v in
                                  (r.split("=", 1) for r in a.run_checkers)})
    except (StageError, ReviewerError, ConfigError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"staged verification/build/{a.bundle_id}: {run['model']['alias']}, shard "
          f"{run['shard']}, requests to ask {run['requests_to_ask']}, commit "
          f"{run['code']['commit']}, dirty {run['code']['dirty']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
