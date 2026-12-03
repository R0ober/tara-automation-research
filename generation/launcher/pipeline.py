"""Run the generation jobs on Minerva one after another, checking each result.

    item-definition.json
      -> inventory job     -> asset-candidates.json
      -> consolidate job   -> consolidated-inventory.json
      -> scenarios job     -> stage2-*/scenarios.db and threat-scenarios.json

Everything is saved in a local run folder, ``<output_root>/stage1-*/``.
"""

import json
import tempfile
from pathlib import Path

from generation.launcher import checks, jobs, minerva
from generation.src.tara_generation.threat_scenarios import handoff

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

    run_scenarios(run_dir, verbose)
    return run_dir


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


def run_scenarios(run_dir: Path, verbose: bool = False, *, resume_from: Path | None = None) -> Path:
    """Runs the scenarios job for a finished Stage 1 run folder.

    Args:
        run_dir: A local ``stage1-*`` folder with item-definition.json and
            consolidated-inventory.json.
        verbose: Show every file transfer.
        resume_from: An earlier ``stage2-*/scenarios.db`` to continue from.
            Only its unfinished assets run again.

    Returns:
        The new local ``stage2-*`` folder, or ``resume_from``'s folder if it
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
                database = handoff.verify_completed_run(item, resume_from, inventory_sha256)
                print(f"Stage 3 input  {database}", flush=True)
                return resume_from.parent
            inputs.append(checkpoint)
        output = Path(tempfile.mkdtemp(prefix="stage2-", dir=run_dir))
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
    database = handoff.verify_completed_run(item, output / "scenarios.db", inventory_sha256)
    print(f"Stage 3 input  {database}", flush=True)
    return output
