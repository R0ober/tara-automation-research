"""Build the Minerva upload bundle for an LLM reviewer A run.

    python verification/experiments/minerva/stage.py --run-id gemma3-27b-v1-smoke-1 \
        --cases CASE_IDS [--split dev|test] [--dataset DIR] [--with-clean]

Writes verification/build/minerva-input/:

    src/tara_verification/      reviewer code (the package; no data)
    data/<split>/context/       item definition and functional specification
    data/<split>/cases/<id>/    the selected cases: tara.json and, if the case
                                has them, its own context files
    data/clean/tara.json        canonical baseline TARA (with --with-clean, only
                                for older datasets without a clean case)
    configs/<config>.json       model config
    run.json                    run IDs, split, case selection, clean run on/off,
                                code commit, SHA-256 of the dataset manifest

The dev split is the default. The test split is staged only from a frozen
dataset (ADR 0002). Every file must match the SHA-256 that its manifest
records, and the dataset must be committed with no local changes. Its
manifest must name the baseline tags, clean code and the committed dataset
configuration. The reviewer code and configs must be committed as well.

Labels, the dataset manifest and rejected.jsonl never enter the bundle: the
bundle is checked after it is written and removed if the check fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

VERIFICATION = Path(__file__).resolve().parents[2]
REPO = VERIFICATION.parent
DEFAULT_DATASET = VERIFICATION / "datasets" / "v1"
DEFAULT_OUT = VERIFICATION / "build" / "minerva-input"
DEFAULT_CONFIG = VERIFICATION / "configs" / "minerva-gemma3-27b.json"
PACKAGE = VERIFICATION / "src" / "tara_verification"
SPLITS = ("dev", "test")  # test only from a frozen dataset (ADR 0002)
FORBIDDEN_DIRS = {"labels"}
FORBIDDEN_FILES = {"manifest.json", "rejected.jsonl"}
CASE_ID_RE = re.compile(r"^c-[0-9a-f]{6}$")
# A case directory: the TARA and, optionally, its own context (review/layout.py).
CASE_FILES = ("tara.json", "item-definition.json", "functional-specification.txt")


def _clean_cases(dataset: Path) -> list:
    """clean_cases of the dataset manifest. Read here, on the laptop; the
    manifest itself never enters the bundle."""
    try:
        return json.loads((dataset / "manifest.json").read_text("utf-8")).get(
            "clean_cases") or []
    except (OSError, ValueError, AttributeError):
        return []


def _manifest_sha256(dataset: Path) -> str | None:
    """SHA-256 of the dataset manifest, so a run names the build it reviewed."""
    try:
        return hashlib.sha256((dataset / "manifest.json").read_bytes()).hexdigest()
    except OSError:
        return None


RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class StageError(Exception):
    pass


def bundle_problems(root: Path) -> list[str]:
    """Everything in the bundle that could expose ground truth."""
    problems = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part.lower() in FORBIDDEN_DIRS for part in rel.parts):
            problems.append(f"{rel}: path contains a labels directory")
        elif path.is_file() and path.name.lower() in FORBIDDEN_FILES:
            problems.append(f"{rel}: forbidden file {path.name}")
        elif path.is_file() and path.suffix == ".json":
            try:
                data = json.loads(path.read_text("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and "defects" in data:
                problems.append(f"{rel}: looks like a label file (top-level 'defects')")
    return problems


def _import_src() -> None:
    src = str(VERIFICATION / "src")
    if src not in sys.path:
        sys.path.insert(0, src)


def _changed(*paths: str) -> bool:
    """Whether git reports local changes under paths; a git error counts."""
    st = git("status", "--porcelain", "--untracked-files=all", "--", *paths)
    return st is None or bool(st)


def frozen_problems(dataset: Path) -> list[str]:
    """Why a dataset is not frozen (ADR 0001, ADR 0002): files that differ
    from the hashes its manifest records, local changes against the committed
    dataset, or a manifest without baseline tags, from unclean code or from
    another configuration."""
    _import_src()
    from tara_verification.injection.write import check_file_hashes
    problems = check_file_hashes(dataset)
    rel = dataset.resolve()
    if not git("ls-files", "--", str(rel / "manifest.json")):
        problems.append(f"{dataset} is not committed")
    elif _changed(str(rel)):
        problems.append(f"{dataset} has local changes")
    try:
        manifest = json.loads((dataset / "manifest.json").read_text("utf-8"))
        inputs, code, config = manifest["inputs"], manifest["code"], manifest["config"]
        untagged = sorted(s for s, rec in inputs.items() if not rec.get("tag"))
        cfg = VERIFICATION / "configs" / config["file"]
        cfg_sha = hashlib.sha256(cfg.read_bytes()).hexdigest() if cfg.is_file() else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return problems + [f"cannot read the dataset manifest: {exc!r}"]
    if untagged:
        problems.append(f"the manifest names no baseline tag for {untagged}")
    if code.get("dirty") is not False:
        problems.append("the dataset was generated from code with local changes")
    if cfg_sha != config.get("sha256"):
        problems.append(f"the manifest's configuration differs from {cfg}")
    return problems


def code_problems(config: Path) -> list[str]:
    """Why the reviewer code is not ready for a test run: local changes, or a
    model config that is not committed."""
    problems = []
    if _changed("verification/src", "verification/configs"):
        problems.append("verification/src or verification/configs has local changes")
    if not git("ls-files", "--", str(config.resolve())):
        problems.append(f"{config} is not committed")
    return problems


def git(*args: str) -> str | None:
    try:
        r = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True,
                           check=False)
    except OSError:
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def export_clean(system: str, dataset: Path) -> str:
    """Canonical text of the baseline TARA the dataset was generated from, from
    the existing export code. The revision and the TARA hash come from the
    dataset manifest, so an older dataset gets its own baseline, not the
    current default one."""
    _import_src()
    from tara_verification.evaluation.baseline import canonical_baseline
    from tara_verification.injection.load import InputError, input_paths
    try:
        manifest = json.loads((dataset / "manifest.json").read_text("utf-8"))
        inputs = manifest["inputs"]
        rev, want = inputs["rev"], inputs["files"][input_paths(system)["tara"]]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise StageError(f"cannot read the {system} baseline from "
                         f"{dataset / 'manifest.json'}: {exc!r}") from exc
    if inputs.get("system") != system:
        raise StageError(f"the dataset is of {inputs.get('system')!r}, not {system!r}")
    try:
        text, raw_sha = canonical_baseline(REPO, system, rev)
    except InputError as exc:
        raise StageError(f"cannot export the {system} baseline at {rev}: {exc}") from exc
    if raw_sha != want:
        raise StageError(f"the {system} baseline at {rev} has TARA SHA-256 {raw_sha}, "
                         f"but the dataset was generated from {want}")
    return text


def stage(*, run_id: str, cases: list[str] | None, with_clean: bool, clean_run_id: str | None,
          dataset: Path, out: Path, config: Path, system: str,
          clean_text: str | None = None, split_name: str = "dev") -> dict:
    for rid in (run_id, clean_run_id):
        if rid is not None and not RUN_ID_RE.match(rid):
            raise StageError(f"bad run ID {rid!r}")
    if split_name not in SPLITS:
        raise StageError(f"unknown split {split_name!r}; use one of {SPLITS}")
    if split_name == "test":
        if with_clean:
            raise StageError("--with-clean is for the dev split only")
        problems = frozen_problems(dataset) + code_problems(config)
        if problems:
            raise StageError("the test split is staged only from a frozen dataset:\n  "
                             + "\n  ".join(problems[:20]))
    split = dataset / split_name
    case_root = split / "cases"
    if not case_root.is_dir():
        raise StageError(f"{case_root} does not exist")
    available = sorted(d.name for d in case_root.iterdir() if d.is_dir())
    selected = available if not cases else cases
    unknown = sorted(set(selected) - set(available))
    if unknown:
        raise StageError(f"unknown {split_name} case IDs: {unknown}")
    if len(set(selected)) != len(selected):
        raise StageError("duplicate case IDs")
    if not all(CASE_ID_RE.match(c) for c in selected):
        raise StageError("case IDs must look like c-xxxxxx")
    if not config.is_file():
        raise StageError(f"{config} does not exist")
    if with_clean and _clean_cases(dataset):
        raise StageError("the dataset already holds a clean case, which the dev run "
                         "reviews; drop --with-clean")
    if with_clean and clean_text is None:
        clean_text = export_clean(system, dataset)

    if out.exists():
        shutil.rmtree(out)
    try:
        shutil.copytree(PACKAGE, out / "src" / "tara_verification",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        if (split / "context").is_dir():
            shutil.copytree(split / "context", out / "data" / split_name / "context")
        for cid in selected:
            dst = out / "data" / split_name / "cases" / cid
            dst.mkdir(parents=True)
            # tara.json plus the case's own context, if any (review/layout.py).
            for name in CASE_FILES:
                if (case_root / cid / name).is_file():
                    shutil.copy2(case_root / cid / name, dst / name)
        clean_sha = None
        if with_clean:
            text = clean_text
            path = out / "data" / "clean" / "tara.json"
            path.parent.mkdir(parents=True)
            path.write_text(text, "utf-8")
            clean_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
        (out / "configs").mkdir()
        shutil.copy2(config, out / "configs" / config.name)
        run = {
            "run_id": run_id,
            "split": split_name,
            "dataset_manifest_sha256": _manifest_sha256(dataset),
            "cases": selected,
            "with_clean": with_clean,
            "clean_run_id": (clean_run_id or f"{run_id}-clean") if with_clean else None,
            "clean_system": system if with_clean else None,
            "clean_tara_sha256": clean_sha,
            "config": f"configs/{config.name}",
            "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
            "code": {"commit": git("rev-parse", "HEAD"),
                     "dirty": bool(git("status", "--porcelain", "--", "verification/src",
                                       "verification/configs"))},
            "staged_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        (out / "run.json").write_text(json.dumps(run, indent=2) + "\n", "utf-8")
        problems = bundle_problems(out)
        if problems:
            raise StageError("bundle failed the label check:\n  " + "\n  ".join(problems))
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    return run


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run-id", required=True)
    p.add_argument("--cases", help="comma-separated case IDs of the split (default: all)")
    p.add_argument("--split", choices=SPLITS, default="dev",
                   help="split to stage; test needs a frozen dataset (ADR 0002)")
    p.add_argument("--with-clean", action="store_true",
                   help="also review the canonical clean baseline")
    p.add_argument("--clean-run-id", help="run ID of the clean run (default: <run-id>-clean)")
    p.add_argument("--system", default="bbw", help="baseline system for --with-clean")
    p.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = p.parse_args(argv)
    cases = [c.strip() for c in args.cases.split(",") if c.strip()] if args.cases else None
    try:
        run = stage(run_id=args.run_id, cases=cases, with_clean=args.with_clean,
                    clean_run_id=args.clean_run_id, dataset=args.dataset, out=args.out,
                    config=args.config, system=args.system, split_name=args.split)
    except StageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"staged {args.out}: run {run['run_id']}, {run['split']} split, "
          f"{len(run['cases'])} cases, "
          f"clean run {run['clean_run_id']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
