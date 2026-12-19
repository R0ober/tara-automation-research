"""Run the generation pipeline many times and keep every run, for the evaluation metrics.

There are two modes. Each keeps its runs in its own folder of an experiment.

    full     The whole pipeline from the approved item, once per run. Used for
             known-scenario coverage and the vulnerability detection rate,
             because those depend on what Stage 2 finds.
    stage3   Only Stage 3, once per run, on one frozen Stage 2 result. Every
             run sees the same threat scenarios, so the trees can be compared
             (consistency, attack-path validity, hallucination rate).

Run from the repository root:

    python3 -m generation.launcher.repeat_runs full --experiment ota-adas \\
        --item shared/architecture/ota-adas/item-definition.json --runs 10

    # Stage 3 on an existing Stage 2 folder (one without attack trees):
    python3 -m generation.launcher.repeat_runs stage3 --experiment ota-adas \\
        --stage2-dir tmp/minerva/stage1-abc/stage2-xyz --runs 10

    # Or let it run Stage 1 and 2 once to make the frozen base:
    python3 -m generation.launcher.repeat_runs stage3 --experiment ota-adas \\
        --item shared/architecture/ota-adas/item-definition.json --runs 10

The results are kept in git, so everyone sees each other's runs:

    generation/evaluation/runs/<experiment>/
    ├── full-pipeline/
    │   ├── manifest.json   what made the runs: image, job script, model, chat settings, inputs
    │   └── run-01/         item-definition.json, asset-candidates.json, consolidated-inventory.json,
    │                       scenarios.db, threat-scenarios.json, attack-trees.json, status.json
    └── stage3/
        ├── manifest.json
        ├── base/           the frozen Stage 1 and 2 result that every run starts from
        └── run-01/         scenarios.db (the base plus this run's trees), attack-trees.json, status.json

Running the command again adds runs after the last one. It refuses when the
client image, job script, model, chat settings or inputs differ from the
manifest, because the new runs would not be comparable with the old ones.
A failed run is kept. Its status.json says which step failed, and the trees
it did finish still count as data. Add --resume to retry only the unfinished
trees of runs that got through Stage 2; the earlier outcome stays in the
run's status.json under "resumed".
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from generation.launcher import checks, minerva, pipeline, review_and_submit

RUNS_ROOT = minerva.GENERATION / "evaluation/runs"
CHAT_CONFIG = minerva.GENERATION / "src/tara_generation/config.py"
SOURCE = minerva.GENERATION / "src"
MODE_FOLDERS = {"full": "full-pipeline", "stage3": "stage3"}
BASE_STAGE1_FILES = ("item-definition.json", "asset-candidates.json", "consolidated-inventory.json")
BASE_STAGE2_FILES = ("scenarios.db", "threat-scenarios.json")
RUN_NAME = re.compile(r"^run-(\d+)$")

_print_lock = threading.Lock()


def say(run: str, message: str) -> None:
    """Prints one progress line for one run. Runs in parallel share the terminal."""
    with _print_lock:
        print(f"[{run}] {message}", flush=True)


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json(path: Path, payload: dict) -> None:
    """Writes JSON to a temporary file and moves it into place."""
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


# --- What produced the runs ---------------------------------------------------------


def describe_setup() -> dict:
    """Everything that decides model behaviour, so later runs can be checked against it.

    Minerva runs the code inside client.sif, so the image hash identifies the
    prompts and agents that ran. The job script names the model weights.
    """
    job_script = minerva.JOB_SCRIPT.read_text(encoding="utf-8")
    weights = re.search(r"^weights=(\S+)", job_script, re.MULTILINE)
    return {
        "client_image_sha256": checks.sha256_of_file(minerva.IMAGE),
        "job_script_sha256": checks.sha256_of_file(minerva.JOB_SCRIPT),
        "model_weights": weights.group(1) if weights else None,
        "chat_settings": dict(
            re.findall(r"^(\w+_CHAT) = ChatSettings\((.*)\)$", CHAT_CONFIG.read_text(encoding="utf-8"), re.MULTILINE)
        ),
    }


def git_state() -> dict:
    """The commit of this checkout, and whether the code that goes into the image has local changes.

    Recorded for people reading the results. The image hash in the manifest is
    what the runs are compared on.
    """
    repository = minerva.GENERATION.parent

    def git(*arguments: str) -> str | None:
        try:
            return subprocess.check_output(["git", "-C", repository, *arguments], text=True).strip()
        except (OSError, subprocess.CalledProcessError):
            return None

    changes = git("status", "--porcelain", "--", "generation/src", "generation/experiments/demo/pipeline")
    return {"commit": git("rev-parse", "HEAD"), "uncommitted_changes": None if changes is None else bool(changes)}


def check_image_is_current() -> None:
    """Refuses an image that is older than the code it should contain.

    Raises:
        ValueError: If the image is missing or a file in src/ changed after it was built.
    """
    if not minerva.IMAGE.is_file():
        raise ValueError(
            f"Missing {minerva.IMAGE}. From generation/experiments/demo run: "
            "apptainer build pipeline/client.sif pipeline/client.def"
        )
    built = minerva.IMAGE.stat().st_mtime
    newer = sorted(str(path.relative_to(SOURCE)) for path in SOURCE.rglob("*.py") if path.stat().st_mtime > built)
    if newer:
        raise ValueError(
            f"{minerva.IMAGE.name} is older than {', '.join(newer[:3])}"
            f"{' and more' if len(newer) > 3 else ''}. Rebuild it so the runs use the current code."
        )


def open_experiment(folder: Path, fingerprint: dict) -> None:
    """Creates the manifest, or checks that new runs match the existing one.

    Raises:
        ValueError: If the folder already holds runs made with a different setup or inputs.
    """
    manifest = folder / "manifest.json"
    if manifest.is_file():
        recorded = json.loads(manifest.read_text(encoding="utf-8"))
        different = [key for key, value in fingerprint.items() if recorded.get(key) != value]
        if different:
            raise ValueError(
                f"{folder} holds runs made with a different {', '.join(different)}. "
                "The new runs would not be comparable. Use a new --experiment name."
            )
        return
    folder.mkdir(parents=True, exist_ok=True)
    write_json(manifest, {**fingerprint, "created_at": now(), "git": git_state()})


def reserve_run_folders(folder: Path, count: int) -> list[Path]:
    """Creates the next ``count`` run folders after the existing ones."""
    numbers = [int(match.group(1)) for path in folder.iterdir() if (match := RUN_NAME.match(path.name))]
    start = max(numbers, default=0) + 1
    runs = [folder / f"run-{number:02d}" for number in range(start, start + count)]
    for run in runs:
        run.mkdir()
    return runs


# --- Reading results ----------------------------------------------------------------


def count_trees(database: Path) -> dict | None:
    """Counts the threat scenarios and their completed and failed trees, or None without a database."""
    if not database.is_file():
        return None
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        total = db.execute("SELECT count(*) FROM threat_scenarios").fetchone()[0]
        if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='attack_tree_passes'").fetchone():
            return {"threat_scenarios": total, "completed": 0, "failed": 0}
        statuses = dict(db.execute("SELECT status, count(*) FROM attack_tree_passes GROUP BY status").fetchall())
    return {"threat_scenarios": total, "completed": statuses.get("completed", 0), "failed": statuses.get("failed", 0)}


def keep_partial_trees(run: Path) -> None:
    """After a failed Stage 3 job, makes the downloaded partial database the run's result.

    The partial database holds the Stage 2 data plus every tree that finished.
    """
    partial = run / "attack-paths.partial.db"
    if partial.is_file():
        partial.replace(run / "scenarios.db")


# --- One run of each mode -----------------------------------------------------------


def full_run(run: Path, item: bytes, verbose: bool, status: dict) -> None:
    """Runs all stages into ``run``. ``status["step"]`` names the stage in progress."""
    try:
        status["step"] = "stage1"
        pipeline.run_stage1(item, run, verbose)
        status["step"] = "stage2"
        pipeline.run_scenarios(run, verbose, output=run)
        status["step"] = "stage3"
        pipeline.run_attack_paths(run, verbose, stage1_dir=run)
    finally:
        keep_partial_trees(run)


def stage3_run(run: Path, base: Path, verbose: bool, status: dict) -> None:
    """Runs Stage 3 on a copy of the frozen base database."""
    status["step"] = "stage3"
    shutil.copyfile(base / "scenarios.db", run / "scenarios.db")
    try:
        pipeline.run_attack_paths(run, verbose, stage1_dir=base)
    finally:
        keep_partial_trees(run)


def resume_run(run: Path, stage1_dir: Path, verbose: bool, status: dict) -> None:
    """Retries only the trees of ``run`` that failed or never ran. Completed trees are kept."""
    status["step"] = "stage3"
    try:
        pipeline.run_attack_paths(run, verbose, resume_from=run / "scenarios.db", stage1_dir=stage1_dir)
    finally:
        keep_partial_trees(run)


def can_resume(run: Path) -> bool:
    """True for a run that got through Stage 2 but has trees left to make."""
    status = json.loads((run / "status.json").read_text(encoding="utf-8"))
    trees = count_trees(run / "scenarios.db") if status.get("step") == "stage3" else None
    return status.get("state") != "completed" and bool(trees) and trees["completed"] < trees["threat_scenarios"]


def execute(run: Path, mode: str, work: Callable[[dict], None], *, resume: bool = False) -> dict:
    """Runs one run and records its outcome in status.json, whatever happens.

    ``work`` gets the status dict and sets ``step`` as it goes. After a
    failure, ``step`` says which stage failed. When ``resume`` is set, the
    earlier outcome is kept in the ``resumed`` list, oldest first, so the
    first attempt's failures still count in the evaluation.
    """
    status = {"run": run.name, "mode": mode, "state": "running", "started_at": now(), "git": git_state()}
    if resume:
        previous = json.loads((run / "status.json").read_text(encoding="utf-8"))
        attempt = {key: previous[key] for key in ("error", "finished_at", "trees", "slurm_job") if key in previous}
        status["started_at"] = previous.get("started_at", status["started_at"])
        status["resumed"] = [*previous.get("resumed", []), attempt]
        status["resumed_at"] = now()
    write_json(run / "status.json", status)
    say(run.name, "started")
    try:
        work(status)
        status["state"] = "completed"
        del status["step"]
    except Exception as error:  # noqa: BLE001 - one failed run must not lose the others' results.
        status["state"] = "failed"
        status["error"] = f"{type(error).__name__}: {error}"
    status["finished_at"] = now()
    try:
        status["trees"] = count_trees(run / "scenarios.db")
    except sqlite3.Error as error:
        status["trees"] = None
        status["tree_count_error"] = str(error)
    write_json(run / "status.json", status)
    say(run.name, f"{status['state']}  trees {status['trees']}  {status.get('error', '')}".rstrip())
    return status


# --- The frozen Stage 3 base --------------------------------------------------------


def check_base(base: Path) -> None:
    """Checks that a base is a complete Stage 2 result without any attack trees.

    Raises:
        ValueError: If a file is missing, Stage 2 is incomplete, or trees exist.
            Stage 3 skips threats that already have a tree, so a base with
            trees would make every run copy them.
    """
    for name in (*BASE_STAGE1_FILES, *BASE_STAGE2_FILES):
        if not (base / name).is_file():
            raise ValueError(f"Expected {name} in {base}.")
    inventory_sha256 = checks.sha256_of_file(base / "consolidated-inventory.json")
    checks.verify_completed_run(base / "item-definition.json", base / "scenarios.db", inventory_sha256)
    trees = count_trees(base / "scenarios.db")
    if trees["completed"] or trees["failed"]:
        raise ValueError(
            f"{base / 'scenarios.db'} already has attack trees, and Stage 3 would skip those threats. "
            "Use a Stage 2 folder from before Stage 3, or pass --item to make a new base."
        )


def copy_base(stage2_dir: Path, base: Path) -> None:
    """Copies an existing Stage 1 and 2 result into ``base``.

    The Stage 1 files are taken from ``stage2_dir`` itself if they are there
    (a run folder of this script), otherwise from its parent (a launcher
    ``stage1-*/stage2-*`` folder).
    """
    stage1_dir = stage2_dir if (stage2_dir / "item-definition.json").is_file() else stage2_dir.parent
    staging = Path(tempfile.mkdtemp(prefix=".base-", dir=base.parent))
    for name in BASE_STAGE1_FILES:
        shutil.copyfile(stage1_dir / name, staging / name)
    for name in BASE_STAGE2_FILES:
        shutil.copyfile(stage2_dir / name, staging / name)
    try:
        check_base(staging)
    except (ValueError, sqlite3.Error):
        shutil.rmtree(staging)
        raise
    staging.rename(base)


def build_base(item: bytes, base: Path, verbose: bool) -> None:
    """Runs Stage 1 and 2 once and saves the result as ``base``.

    Raises:
        RuntimeError: If a job fails. The partial result stays in a
            ``.base-*`` folder next to ``base`` for inspection.
    """
    staging = Path(tempfile.mkdtemp(prefix=".base-", dir=base.parent))
    say("base", f"running Stage 1 and 2 in {staging}")
    pipeline.run_stage1(item, staging, verbose)
    pipeline.run_scenarios(staging, verbose, output=staging)
    check_base(staging)
    staging.rename(base)
    say("base", "ready")


# --- Command line -------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description="Repeat pipeline runs and keep them for evaluation.")
    parser.add_argument("mode", choices=sorted(MODE_FOLDERS), help="full: every stage. stage3: only attack trees.")
    parser.add_argument("--experiment", required=True, help="Folder name under generation/evaluation/runs/.")
    parser.add_argument("--runs", type=int, default=10, help="How many new runs to add (default 10).")
    parser.add_argument("--parallel", type=int, default=3, help="Runs in flight at once (default 3).")
    parser.add_argument("--item", type=Path, help="Item definition to review and run (full, or a new stage3 base).")
    parser.add_argument("--stage2-dir", type=Path, help="stage3: an existing Stage 2 folder to use as the base.")
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Instead of adding runs, retry the unfinished trees of runs that did not complete.",
    )
    parser.add_argument("--exclude-nodes", help="Keep jobs off these Minerva nodes, comma-separated (e.g. europa).")
    parser.add_argument("--output-root", type=Path, default=RUNS_ROOT, help=argparse.SUPPRESS)
    parser.add_argument("--verbose", action="store_true", help="Show all file transfers.")
    args = parser.parse_args()

    if args.runs < 1 or args.parallel < 1:
        parser.error("--runs and --parallel must be at least 1.")
    if args.experiment != Path(args.experiment).name or args.experiment.startswith("."):
        parser.error("--experiment must be a plain folder name.")
    if args.item and args.stage2_dir:
        parser.error("Pass --item or --stage2-dir, not both.")
    if args.resume and (args.item or args.stage2_dir):
        parser.error("--resume works on existing runs. Leave out --item and --stage2-dir.")
    if args.item and not args.item.is_file():
        parser.error(f"Expected an item definition at {args.item}")

    if args.exclude_nodes:
        minerva.EXTRA_SLURM_OPTIONS.append(f"--exclude={args.exclude_nodes}")

    folder = args.output_root / args.experiment / MODE_FOLDERS[args.mode]
    base = folder / "base"
    try:
        check_image_is_current()
        setup = describe_setup()

        if args.resume:
            manifest = folder / "manifest.json"
            if not manifest.is_file():
                parser.error(f"No runs to resume in {folder}.")
            open_experiment(folder, {"mode": args.mode, **setup})
            stage1_dirs = {}
            for run in sorted(path for path in folder.iterdir() if RUN_NAME.match(path.name)):
                if can_resume(run):
                    stage1_dirs[run] = base if args.mode == "stage3" else run
            if not stage1_dirs:
                print(f"Nothing to resume in {folder}.", flush=True)
                return 0
            runs = list(stage1_dirs)
            tasks = {
                run: (lambda status, run=run: resume_run(run, stage1_dirs[run], args.verbose, status)) for run in runs
            }
        elif args.mode == "full":
            if not args.item:
                parser.error("full needs --item.")
            item = review_and_submit.approve_item(args.item)
            open_experiment(folder, {"mode": args.mode, **setup, "item_sha256": hashlib.sha256(item).hexdigest()})
            runs = reserve_run_folders(folder, args.runs)
            tasks = {run: (lambda status, run=run: full_run(run, item, args.verbose, status)) for run in runs}
        else:
            folder.mkdir(parents=True, exist_ok=True)
            if not base.is_dir():
                if args.stage2_dir:
                    copy_base(args.stage2_dir.resolve(), base)
                elif args.item:
                    build_base(review_and_submit.approve_item(args.item), base, args.verbose)
                else:
                    parser.error(f"{base} does not exist yet. Pass --stage2-dir or --item to make it.")
            elif args.item or args.stage2_dir:
                parser.error(f"{base} already exists. Leave out --item and --stage2-dir to add runs to it.")
            check_base(base)
            open_experiment(
                folder,
                {
                    "mode": args.mode,
                    **setup,
                    "item_sha256": checks.sha256_of_file(base / "item-definition.json"),
                    "base_scenarios_sha256": checks.sha256_of_file(base / "scenarios.db"),
                },
            )
            runs = reserve_run_folders(folder, args.runs)
            tasks = {run: (lambda status, run=run: stage3_run(run, base, args.verbose, status)) for run in runs}
    except (ValueError, RuntimeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Could not start the runs: {error}\n")

    action = "Resuming" if args.resume else "Starting"
    print(f"{action} {', '.join(run.name for run in runs)} in {folder}", flush=True)
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        futures = [pool.submit(execute, run, args.mode, task, resume=args.resume) for run, task in tasks.items()]
        results = [future.result() for future in as_completed(futures)]

    results.sort(key=lambda status: status["run"])
    print("\nRun      State      Trees completed / threats", flush=True)
    for status in results:
        trees = status.get("trees") or {}
        failed = f"  failed in {status['step']}" if status["state"] == "failed" else ""
        completed, threats = trees.get("completed", "-"), trees.get("threat_scenarios", "-")
        print(f"{status['run']:<8} {status['state']:<10} {completed} / {threats}{failed}", flush=True)
    print(f"\nTo share the runs:  git add {os.path.relpath(folder.parent)}", flush=True)
    return 0 if all(status["state"] == "completed" for status in results) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
