"""Build the Minerva upload bundle for one cross-check annotator run.

    python verification/experiments/minerva/annotate/stage_annotate.py \\
        --annotator qwen --run-id qwen-smoke-1 \\
        (--bundle DIR | --dataset DIR --cases IDS) [--kv-q8]

--bundle takes the blind bundle that "python -m tara_verification.crosscheck
export" wrote; that is the real cross-check. --dataset with --cases takes
dev cases of a dataset instead, for a smoke run that checks the model fits
before the cross-check cases exist. Writes verification/build/minerva-annotate-input/:

    src/tara_verification/        package code (with the annotator prompt)
    bundle/cases/<id>/            tara.json, item-definition.json, functional-specification.txt
    configs/<config>.json         annotator model config
    annotate.sh                   the job body, run by job.sh or job-l40s.sh
    run.json                      run ID, model, files and hashes, server options, code commit

Labels, manifests, patch files and rejected.jsonl never enter the bundle: it
is checked after it is written and removed if the check fails.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFICATION = HERE.parents[2]
DEFAULT_OUT = VERIFICATION / "build" / "minerva-annotate-input"
CONFIGS = VERIFICATION / "configs"
ANNOTATORS = HERE / "annotators.json"
BODY = HERE / "annotate.sh"
# A quantized V cache needs flash attention; "-fa on" makes the server fail at
# once if it is not available instead of choosing for itself.
KV_Q8 = ["-fa", "on", "-ctk", "q8_0", "-ctv", "q8_0"]

# Shared checks and helpers of the reviewer staging script (one directory up).
_spec = importlib.util.spec_from_file_location("minerva_stage", HERE.parent / "stage.py")
_stage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_stage)
StageError = _stage.StageError
CASE_FILES = _stage.CASE_FILES
CASE_ID_RE = _stage.CASE_ID_RE
RUN_ID_RE = _stage.RUN_ID_RE
PACKAGE = _stage.PACKAGE


def annotators() -> dict:
    data = json.loads(ANNOTATORS.read_text("utf-8"))
    return {k: v for k, v in data.items() if k != "comment"}


def problems(root: Path) -> list[str]:
    """The reviewer bundle check, plus patch files, which the reviewer bundle
    cannot hold."""
    found = _stage.bundle_problems(root)
    for path in sorted(root.rglob("*.json")):
        try:
            data = json.loads(path.read_text("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and "patch_id" in data:
            found.append(f"{path.relative_to(root)}: looks like a patch file (top-level 'patch_id')")
    return found


def _case_sources(bundle: Path | None, dataset: Path | None,
                  cases: list[str] | None) -> dict[str, Path]:
    """Case ID -> source case directory holding all three case files."""
    if (bundle is None) == (dataset is None):
        raise StageError("give either --bundle or --dataset with --cases")
    if bundle is not None:
        if cases:
            raise StageError("--cases goes with --dataset; a bundle is staged whole")
        root = bundle / "cases"
    else:
        if not cases:
            raise StageError("--dataset needs --cases (a smoke run takes a few dev cases)")
        root = dataset / "dev" / "cases"  # smoke runs take dev cases only
    if not root.is_dir():
        raise StageError(f"{root} does not exist")
    available = sorted(d.name for d in root.iterdir() if d.is_dir())
    selected = cases or available
    if not selected:
        raise StageError(f"{root} holds no case")
    unknown = sorted(set(selected) - set(available))
    if unknown:
        raise StageError(f"unknown case IDs: {unknown}")
    if len(set(selected)) != len(selected):
        raise StageError("duplicate case IDs")
    if not all(CASE_ID_RE.match(c) for c in selected):
        raise StageError("case IDs must look like c-xxxxxx")
    out = {}
    for cid in selected:
        missing = [n for n in CASE_FILES if not (root / cid / n).is_file()]
        if missing:
            raise StageError(f"{cid} lacks {missing}; a cross-check case carries its own context")
        out[cid] = root / cid
    return out


def stage(*, annotator: str, run_id: str, out: Path, bundle: Path | None = None,
          dataset: Path | None = None, cases: list[str] | None = None,
          kv_q8: bool = False) -> dict:
    table = annotators()
    if annotator not in table:
        raise StageError(f"unknown annotator {annotator!r}; choose from {sorted(table)}")
    if not RUN_ID_RE.match(run_id):
        raise StageError(f"bad run ID {run_id!r}")
    model = table[annotator]
    config = CONFIGS / model["config"]
    if not config.is_file():
        raise StageError(f"{config} does not exist")
    if json.loads(config.read_text("utf-8")).get("model") != model["alias"]:
        raise StageError(f"{config.name}: model is not the server alias {model['alias']!r}")
    sources = _case_sources(bundle, dataset, cases)

    if out.exists():
        shutil.rmtree(out)
    try:
        shutil.copytree(PACKAGE, out / "src" / "tara_verification",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for cid, src in sources.items():
            dst = out / "bundle" / "cases" / cid
            dst.mkdir(parents=True)
            for name in CASE_FILES:
                shutil.copy2(src / name, dst / name)
        (out / "configs").mkdir()
        shutil.copy2(config, out / "configs" / config.name)
        shutil.copy2(BODY, out / "annotate.sh")
        run = {
            "run_id": run_id,
            "annotator": annotator,
            "kind": "crosscheck" if bundle is not None else "smoke",
            "cases": sorted(sources),
            "config": f"configs/{config.name}",
            "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
            "model": model,
            "server_extra_args": KV_Q8 if kv_q8 else [],
            "code": {"commit": _stage.git("rev-parse", "HEAD"),
                     "dirty": bool(_stage.git("status", "--porcelain", "--",
                                              "verification/src", "verification/configs",
                                              "verification/experiments/minerva"))},
            "staged_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        (out / "run.json").write_text(json.dumps(run, indent=2) + "\n", "utf-8")
        found = problems(out)
        if found:
            raise StageError("bundle failed the label check:\n  " + "\n  ".join(found))
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    return run


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--annotator", required=True, help="annotator name in annotators.json")
    p.add_argument("--run-id", required=True)
    p.add_argument("--bundle", type=Path, help="blind bundle from 'crosscheck export'")
    p.add_argument("--dataset", type=Path, help="dataset directory, for a smoke run")
    p.add_argument("--cases", help="comma-separated dev case IDs of --dataset")
    p.add_argument("--kv-q8", action="store_true",
                   help="8-bit KV cache with flash attention (-fa on -ctk q8_0 -ctv q8_0), "
                        "to fit a model on an L4")
    p.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = p.parse_args(argv)
    cases = [c.strip() for c in args.cases.split(",") if c.strip()] if args.cases else None
    try:
        run = stage(annotator=args.annotator, run_id=args.run_id, out=args.out,
                    bundle=args.bundle, dataset=args.dataset, cases=cases, kv_q8=args.kv_q8)
    except StageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"staged {args.out}: {run['annotator']} run {run['run_id']} ({run['kind']}), "
          f"{len(run['cases'])} cases", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
