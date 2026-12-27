"""Plan reviewer D runs and build their Minerva upload bundle.

    python verification/experiments/decomposed/stage_d.py --bundle-id ID --model MODEL \
        --config CONFIG --run RUN_ID=DATASET [--run ...] [--checkers feasibility=v1] \
        [--shard i/n] [--holdout-look N] [--reuse-plans]

DATASET is a dataset root; its dev split is planned (reviewer_d.plan_run) into
verification/runs/decomposed/<run_id>/, which stays on the laptop. The bundle
in verification/build/<bundle-id>/ holds the reviewer package, the model
config, run.json and, per run, requests.json: messages, parameters and keys,
no case IDs and no labels. It passes the label check of stage.py.

--reuse-plans stages runs that are planned already: for another shard, or to
continue an interrupted job. Answers that are in the run directory are put
into the bundle, so the job does not ask for them again.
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
    DEFAULT_LEDGER, parse_checkers, plan_run)
from tara_verification.review.run_record import utc_now, write_json  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "minerva_stage", HERE.parent / "minerva" / "stage.py")
stage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stage)

MODELS = HERE.parent / "probe" / "models.json"
RUNS = VERIFICATION / "runs" / "decomposed"


class StageError(Exception):
    pass


def _json(path: Path):
    return json.loads(Path(path).read_text("utf-8"))


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build(*, bundle_id: str, model: str, config: Path, runs: dict[str, Path],
          checkers: dict[str, str], out: Path, runs_dir: Path = RUNS, shard: str = "1/1",
          holdout_look: int | None = None, reuse_plans: bool = False,
          ledger: Path = DEFAULT_LEDGER) -> dict:
    for name in (bundle_id, *runs):
        if not stage.RUN_ID_RE.match(name):
            raise StageError(f"bad ID {name!r}")
    models = _json(MODELS)
    if model not in models or model == "comment":
        raise StageError(f"unknown model {model!r}")
    if _json(config).get("model") != models[model]["alias"]:
        raise StageError(f"{config} is not a config of {model}")
    shard_of([], shard)  # refuses a malformed shard
    if not reuse_plans:
        taken = [r for r in runs if (runs_dir / r).exists()]
        if taken:
            raise StageError(f"runs exist: {taken}; use new run IDs or --reuse-plans")
        for run_id, dataset in runs.items():
            plan_run(split_dir=Path(dataset) / "dev", config_path=config,
                     run_dir=runs_dir / run_id, checkers=checkers, holdout_look=holdout_look,
                     ledger=ledger,
                     dataset_manifest_sha256=_sha256(Path(dataset) / "manifest.json"))
    counts, missing = {}, {}
    if out.exists():
        shutil.rmtree(out)
    try:
        shutil.copytree(stage.PACKAGE, out / "src" / "tara_verification",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (out / "configs").mkdir()
        shutil.copy2(config, out / "configs" / config.name)
        for run_id in runs:
            doc = _json(runs_dir / run_id / "requests.json")
            if doc["model_config_sha256"] != _sha256(config):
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
               "context_tokens": _json(config)["context_tokens"],
               "config": f"configs/{config.name}", "config_sha256": _sha256(config),
               "run_ids": list(runs), "shard": shard, "requests": counts,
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
    p.add_argument("--checkers", default="feasibility=v1")
    p.add_argument("--shard", default="1/1")
    p.add_argument("--holdout-look", type=int)
    p.add_argument("--reuse-plans", action="store_true")
    a = p.parse_args(argv)
    try:
        runs = dict(r.split("=", 1) for r in a.run)
        run = build(bundle_id=a.bundle_id, model=a.model, config=a.config.resolve(),
                    runs={k: Path(v) for k, v in runs.items()},
                    checkers=parse_checkers(a.checkers),
                    out=VERIFICATION / "build" / a.bundle_id, shard=a.shard,
                    holdout_look=a.holdout_look, reuse_plans=a.reuse_plans)
    except (StageError, ReviewerError, ConfigError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"staged verification/build/{a.bundle_id}: {run['model']['alias']}, shard "
          f"{run['shard']}, requests to ask {run['requests_to_ask']}, commit "
          f"{run['code']['commit']}, dirty {run['code']['dirty']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
