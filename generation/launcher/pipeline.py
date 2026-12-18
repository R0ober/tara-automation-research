"""Run the generation jobs on Minerva one after another, checking each result.

    item-definition.json
      -> inventory job     -> asset-candidates.json
      -> consolidate job   -> consolidated-inventory.json
      -> scenarios job     -> stage2-*/scenarios.db and threat-scenarios.json
      -> attack_paths job  -> attack trees added to stage2-*/scenarios.db, and attack-trees.json

Everything is saved in a local run folder, ``<output_root>/stage1-*/``.
"""

import json
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from generation.launcher import checks, jobs, minerva

MITRE_CATALOG = minerva.GENERATION / "data/mitre_attack.db"


def run_pipeline(item: bytes, output_root: Path, verbose: bool = False) -> Path:
    """Runs all three jobs and returns the local run folder.

    Args:
        item: The exact bytes of the approved item definition.
        output_root: The parent folder for local run folders.
        verbose: Show every file transfer.
    """
    if not minerva.IMAGE.is_file():
        raise ValueError(
            f"Missing {minerva.IMAGE}. From generation/experiments/demo run: "
            "apptainer build pipeline/client.sif pipeline/client.def"
        )

    output_root.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix="stage1-", dir=output_root)).resolve()
    print(f"Local run  {run_dir}", flush=True)

    run_stage1(item, run_dir, verbose)
    stage2 = run_scenarios(run_dir, verbose)
    run_attack_paths(stage2, verbose)
    return run_dir


def run_stage1(item: bytes, run_dir: Path, verbose: bool = False) -> None:
    """Runs the inventory and consolidate jobs, and saves their results in ``run_dir``.

    Writes item-definition.json, asset-candidates.json and consolidated-inventory.json.
    """
    item_path = run_dir / "item-definition.json"
    item_path.write_bytes(item)
    item_sha256 = checks.sha256_of_file(item_path)

    candidates_path = run_dir / "asset-candidates.json"
    candidates = run_json_job(jobs.INVENTORY_JOB, item_path, candidates_path, verbose)
    declared_functions = {function["function_id"] for function in json.loads(item)["item_definition"]["functions"]}
    checks.check_candidate_inventory(candidates_path, candidates, item_sha256, declared_functions)

    consolidated_path = run_dir / "consolidated-inventory.json"
    consolidated = run_json_job(jobs.CONSOLIDATE_JOB, candidates_path, consolidated_path, verbose)
    checks.check_consolidated_inventory(consolidated, item_sha256, checks.sha256_of_file(candidates_path))


def run_json_job(job: jobs.JobSpec, source: Path, destination: Path, verbose: bool) -> dict:
    """Runs a job with one input file and one JSON output, and returns the output.

    Raises:
        RuntimeError: If the job does not complete. For jobs with
            ``keep_partial_output``, the partial output is downloaded to
            ``<name>.partial.json`` first.
    """
    run = minerva.submit_job(job, [source], verbose)
    remote_output = f"{run.output_path}/{destination.name}"
    state = minerva.wait_for_job(run.job_id)

    if state != "COMPLETED":
        if job.keep_partial_output:
            partial = destination.with_name(f"{destination.stem}.partial{destination.suffix}")
            if minerva.scp_download(remote_output, partial, check=False):
                print(f"Downloaded checkpoint {partial}", flush=True)
        raise RuntimeError(
            f"Job {run.job_id} ended in {state}. Check {run.log_path} "
            f"on Minerva. Any checkpoint is at minerva:{remote_output}."
        )

    minerva.scp_download(remote_output, destination, check=True)
    print(f"Downloaded {destination}", flush=True)
    return json.loads(destination.read_text(encoding="utf-8"))


def run_scenarios(
    run_dir: Path, verbose: bool = False, *, resume_from: Path | None = None, output: Path | None = None
) -> Path:
    """Runs the scenarios job for a finished Stage 1 run folder.

    Args:
        run_dir: A local ``stage1-*`` folder with item-definition.json and
            consolidated-inventory.json.
        verbose: Show every file transfer.
        resume_from: An earlier ``stage2-*/scenarios.db`` to continue from.
            Only its unfinished assets run again.
        output: The folder for the results. By default, a new ``stage2-*``
            folder inside ``run_dir``.

    Returns:
        The Stage 2 folder, or ``resume_from``'s folder if it
        had nothing left to do.

    Raises:
        FileNotFoundError: If an input file or the client image is missing.
        RuntimeError: If the job does not complete (results are still downloaded).
        ValueError: If the results are incomplete or belong to other inputs.
    """
    item = run_dir / "item-definition.json"
    inventory = run_dir / "consolidated-inventory.json"
    inputs = [item, inventory, MITRE_CATALOG]
    for path in [*inputs, minerva.IMAGE]:
        if not path.is_file():
            raise FileNotFoundError(path)
    item_sha256 = checks.sha256_of_file(item)
    inventory_sha256 = checks.sha256_of_file(inventory)

    # The temporary folder holds the checkpoint copy until it is uploaded.
    with tempfile.TemporaryDirectory() as folder:
        if resume_from is not None:
            checkpoint = Path(folder) / "checkpoint.db"
            if not checks.snapshot_checkpoint(resume_from, checkpoint, item_sha256, inventory_sha256):
                print(f"All assets already completed in {resume_from}", flush=True)
                database = checks.verify_completed_run(item, resume_from, inventory_sha256)
                print(f"Stage 3 input  {database}", flush=True)
                return resume_from.parent
            inputs.append(checkpoint)
        if output is None:
            output = Path(tempfile.mkdtemp(prefix="stage2-", dir=run_dir))
        else:
            output.mkdir(parents=True, exist_ok=True)
        print(f"Local Stage 2 output: {output}", flush=True)
        run = minerva.submit_job(jobs.SCENARIOS_JOB, inputs, verbose)

    state = minerva.wait_for_job(run.job_id)

    # Download even after a failure: the database is the checkpoint to resume from.
    for name in jobs.SCENARIOS_JOB.outputs:
        if minerva.scp_download(f"{run.output_path}/{name}", output / name, check=state == "COMPLETED"):
            print(f"Downloaded {output / name}", flush=True)

    if state != "COMPLETED":
        raise RuntimeError(f"Stage 2 ended in {state}. See {run.log_path} and checkpoints in {output}.")

    report = json.loads((output / "threat-scenarios.json").read_bytes())
    expected_asset_ids = [asset["asset_id"] for asset in json.loads(inventory.read_bytes())["assets"]]
    checks.check_scenario_report(report, output, item_sha256, inventory_sha256, expected_asset_ids)
    database = checks.verify_completed_run(item, output / "scenarios.db", inventory_sha256)
    print(f"Stage 3 input  {database}", flush=True)
    return output


def run_attack_paths(
    stage2_dir: Path, verbose: bool = False, *, resume_from: Path | None = None, stage1_dir: Path | None = None
) -> Path:
    """Runs Stage 3 on a verified Stage 2 database and adds the attack trees to it.

    Args:
        stage2_dir: A ``stage2-*`` folder whose ``scenarios.db`` is complete.
        verbose: Show every file transfer.
        resume_from: The ``attack-paths.partial.db`` of an earlier failed run.
            Trees already completed in it are kept and only the rest are retried.
        stage1_dir: The folder with item-definition.json and
            consolidated-inventory.json. By default, the parent of ``stage2_dir``.

    Returns:
        The downloaded ``attack-trees.json``.

    Raises:
        RuntimeError: If the job does not complete (the partial database is still downloaded).
        ValueError: If an input does not belong to this run, or a tree is missing.
    """
    stage1_dir = stage2_dir.parent if stage1_dir is None else stage1_dir
    item = stage1_dir / "item-definition.json"
    database = stage2_dir / "scenarios.db"
    inventory_sha256 = checks.sha256_of_file(stage1_dir / "consolidated-inventory.json")
    checks.verify_completed_run(item, database, inventory_sha256)
    report = stage2_dir / "attack-trees.json"
    checkpoint = stage2_dir / "attack-paths.partial.db"

    # The job reads its database as input/scenarios.db, so a resumed run uploads a copy under that name.
    with tempfile.TemporaryDirectory() as folder:
        upload = database
        if resume_from is not None:
            checks.verify_completed_run(item, resume_from, inventory_sha256)
            upload = Path(folder) / "scenarios.db"
            with (
                closing(sqlite3.connect(resume_from.resolve().as_uri() + "?mode=ro", uri=True)) as source,
                closing(sqlite3.connect(upload)) as copy,
            ):
                source.backup(copy)
        run = minerva.submit_job(jobs.ATTACK_PATH_JOB, [item, upload], verbose)

    state = minerva.wait_for_job(run.job_id)
    downloaded = minerva.scp_download(f"{run.output_path}/scenarios.db", checkpoint, check=state == "COMPLETED")
    minerva.scp_download(f"{run.output_path}/attack-trees.json", report, check=state == "COMPLETED")
    if state != "COMPLETED":
        checkpoint_info = f"Resume from {checkpoint}." if downloaded else "No checkpoint downloaded."
        raise RuntimeError(f"Stage 3 ended in {state}. See {run.log_path}. {checkpoint_info}")
    with closing(sqlite3.connect(checkpoint.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        total = db.execute("SELECT count(*) FROM threat_scenarios").fetchone()[0]
        complete = db.execute("SELECT count(*) FROM attack_tree_passes WHERE status='completed'").fetchone()[0]
        trees = db.execute("SELECT count(DISTINCT threat_id) FROM attack_tree_nodes").fetchone()[0]
    if total == 0 or complete != total or trees != total:
        raise ValueError(f"Stage 3 completed {complete} of {total} trees in {checkpoint}.")
    checkpoint.replace(database)
    print(f"Attack trees  {report}", flush=True)
    return report

def run_risk_treatment(
    stage3_dir: Path, verbose: bool = False, *, stage1_dir: Path | None = None
) -> Path:
    """Runs Stage 4 risk determination and mitigation generation on Stage 3 outputs."""
    stage1_dir = stage3_dir.parent if stage1_dir is None else stage1_dir
    item = stage1_dir / "item-definition.json"
    trees = stage3_dir / "attack-trees.json"
    for path in (item, trees):
        if not path.is_file():
            raise FileNotFoundError(path)

    report = stage3_dir / "tara-report.json"
    run = minerva.submit_job(jobs.RISK_JOB, [item, trees], verbose)
    state = minerva.wait_for_job(run.job_id)
    if state != "COMPLETED":
        raise RuntimeError(f"Stage 4 ended in {state}. See {run.log_path}.")
    minerva.scp_download(f"{run.output_path}/tara-report.json", report, check=True)
    print(f"TARA report  {report}", flush=True)
    return report
