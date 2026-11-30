"""Run inventory, consolidation, and threat scenario jobs on Minerva after TARAV approves the item."""

from dataclasses import dataclass
import argparse
import shutil
import hashlib
import json
import shlex
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from infrastructure.minerva import submit  # noqa: E402

JOB = ROOT / "generation/experiments/demo/pipeline/job.sh"
IMAGE = JOB.with_name("client.sif")

ACTIVE_SLURM_STATES = {
    "PENDING", "RUNNING", "CONFIGURING", "COMPLETING", "SUSPENDED",
    "RESIZING", "REQUEUED", "REQUEUE_HOLD", "SIGNALING", "STAGE_OUT",
}
POLL_INTERVAL_S = 15
MAX_MISSING_POLLS = 20


@dataclass(frozen=True)
class RemoteRun:
    dir: str
    job_id: str

    @property
    def output_path(self) -> str:
        return f"{self.dir}/output"

    @property
    def log_path(self) -> str:
        return f"{self.dir}/slurm-{self.job_id}.log"


def _ssh(command: str) -> str:
    return subprocess.check_output(
        ["ssh", *submit.SSH_OPTIONS, "minerva", command],
        text=True,
    )


def _scp_download(remote_file: str, local_target: Path, *, check: bool = True) -> bool:
    temp_file = local_target.with_suffix(f"{local_target.suffix}.part")
    proc = subprocess.run(
        ["scp", *submit.SSH_OPTIONS, f"minerva:{remote_file}", str(temp_file)],
        check=check,
    )
    if proc.returncode != 0:
        temp_file.unlink(missing_ok=True)
        return False
    temp_file.replace(local_target)
    return True


def _parse_job_state(sacct_output: str, job_id: str) -> str | None:
    states = dict(row.split("|", 1) for row in sacct_output.splitlines() if "|" in row)
    raw = states.get(job_id)
    if not raw:
        return None
    return raw.split()[0].rstrip("+")


def wait_for_job(job_id: str) -> str:
    """Wait for Slurm accounting to report a terminal state for job_id."""
    query = shlex.join(["sacct", "-X", "-n", "-P", "-j", job_id, "-o", "JobIDRaw,State"])
    missing = 0

    while True:
        state = _parse_job_state(_ssh(query), job_id)
        if state is None:
            missing += 1
            if missing >= MAX_MISSING_POLLS:
                raise RuntimeError(f"Slurm accounting has no record for job {job_id}.")
        elif state not in ACTIVE_SLURM_STATES:
            return state
        else:
            missing = 0

        time.sleep(POLL_INTERVAL_S)


def _stage_and_submit(sources: list[Path], operation: str, verbose: bool) -> RemoteRun:
    remote_dir = submit.create_run_directory()
    print(f"Run files  minerva:{remote_dir}", flush=True)

    with tempfile.TemporaryDirectory() as staging_dir:
        for source in sources:
            shutil.copyfile(source, Path(staging_dir) / source.name)
        (Path(staging_dir) / "operation").write_text(operation)
        submit.upload_job(remote_dir, IMAGE, Path(staging_dir), JOB, verbose)

    options = ("--gres=gpu:L40s:1", "--time=04:00:00", "--job-name=tara-scenarios") if operation == "scenarios" else ()
    job_id = submit.submit_job(remote_dir, options=options)
    print(f"Submitted  Slurm job {job_id} for {operation}", flush=True)
    return RemoteRun(dir=remote_dir, job_id=job_id)


def _save_failure_checkpoint(run: RemoteRun, destination: Path) -> None:
    if destination.name != "asset-candidates.json":
        return
    checkpoint = destination.with_name("asset-candidates.partial.json")
    if _scp_download(f"{run.output_path}/{destination.name}", checkpoint, check=False):
        print(f"Downloaded checkpoint {checkpoint}", flush=True)


def run_job(source: Path, destination: Path, verbose: bool, operation: str) -> dict:
    """Stage one input, wait for Slurm completion, and download the JSON output."""
    run = _stage_and_submit([source], operation, verbose)
    remote_output = f"{run.output_path}/{destination.name}"
    state = wait_for_job(run.job_id)

    if state != "COMPLETED":
        _save_failure_checkpoint(run, destination)
        raise RuntimeError(
            f"Job {run.job_id} ended in {state}. Check {run.log_path} "
            f"on Minerva. Any checkpoint is at minerva:{remote_output}."
        )

    _scp_download(remote_output, destination, check=True)
    print(f"Downloaded {destination}", flush=True)
    return json.loads(destination.read_text(encoding="utf-8"))


def _validate_inventory(
    inventory_path: Path, payload: dict, expected_input_hash: str, expected_functions: set[str]
) -> None:
    if payload["input_sha256"] != expected_input_hash:
        raise ValueError(f"Item hash mismatch in {inventory_path}")

    seen = set()
    for entry in payload["functions"]:
        function_id = entry["function_id"]
        if function_id in seen:
            raise ValueError(f"Duplicate function {function_id} in {inventory_path}")
        if entry["status"] != "completed":
            raise ValueError(f"Unfinished function {function_id} in {inventory_path}")
        seen.add(function_id)

    if seen != expected_functions:
        missing = sorted(expected_functions - seen)
        unexpected = sorted(seen - expected_functions)
        raise ValueError(f"Function mismatch in {inventory_path}. Missing {missing}, unexpected {unexpected}.")


def _validate_consolidated(
    payload: dict,
    expected_input_hash: str,
    expected_inventory_hash: str,
) -> None:
    if (
        payload["input_sha256"] != expected_input_hash
        or payload["candidate_inventory_sha256"] != expected_inventory_hash
    ):
        raise ValueError("Consolidated inventory does not match the Stage 1 inputs.")


def run_stage2(run_dir: Path, verbose: bool = False, *, resume_from: Path | None = None) -> Path:
    """Submit one job for all assets and fetch its database and export."""
    item = run_dir / "item-definition.json"
    inventory = run_dir / "consolidated-inventory.json"
    catalog = ROOT / "generation/mitre_attack.db"
    inputs = [item, inventory, catalog]
    
    for path in [*inputs, IMAGE]:
        if not path.is_file():
            raise FileNotFoundError(path)
    
    with tempfile.TemporaryDirectory() as folder:
        if resume_from is not None:
            # Snapshot before upload, including committed pages in a possible WAL.
            checkpoint = Path(folder) / "checkpoint.db"
            with closing(sqlite3.connect(resume_from.resolve().as_uri() + "?mode=ro", uri=True)) as src:
                hashes = src.execute("SELECT input_sha256, consolidated_inventory_sha256 FROM run_inputs").fetchone()
                if hashes != (hashlib.sha256(item.read_bytes()).hexdigest(),
                              hashlib.sha256(inventory.read_bytes()).hexdigest()):
                    raise ValueError("Checkpoint does not match the selected Stage 1 run.")
                if not src.execute("SELECT asset_id FROM assets EXCEPT SELECT asset_id FROM scenario_passes").fetchone():
                    print(f"All assets already completed in {resume_from}", flush=True)
                    return resume_from.parent
                with closing(sqlite3.connect(checkpoint)) as dst:
                    src.backup(dst)
            inputs.append(checkpoint)
        output = Path(tempfile.mkdtemp(prefix="stage2-", dir=run_dir))
        print(f"Local Stage 2 output: {output}", flush=True)
        run = _stage_and_submit(inputs, "scenarios", verbose)
    state = wait_for_job(run.job_id)
    
    for name in ("scenarios.db", "threat-scenarios.json"):
        if _scp_download(f"{run.output_path}/{name}", output / name, check=state == "COMPLETED"):
            print(f"Downloaded {output / name}", flush=True)
    
    if state != "COMPLETED":
        raise RuntimeError(f"Stage 2 ended in {state}. See {run.log_path} and checkpoints in {output}.")
    
    report = json.loads((output / "threat-scenarios.json").read_bytes())
    expected = json.loads(inventory.read_bytes())
    
    if (report["input_sha256"] != hashlib.sha256(item.read_bytes()).hexdigest()
            or report["consolidated_inventory_sha256"] != hashlib.sha256(inventory.read_bytes()).hexdigest()
            or sorted(a["asset_id"] for a in report["assets"]) != sorted(a["asset_id"] for a in expected["assets"])
            or any(a["status"] != "completed" for a in report["assets"])):
        raise ValueError(f"Incomplete or mismatched Stage 2 output in {output}")
    
    return output


def run_pipeline(item: bytes, output_root: Path, verbose: bool = False) -> Path:
    """Run all three jobs and return the local run directory."""
    if not IMAGE.is_file():
        raise ValueError(
            f"Missing {IMAGE}. From generation/experiments/demo run: "
            "apptainer build pipeline/client.sif pipeline/client.def"
        )

    output_root.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix="stage1-", dir=output_root)).resolve()
    print(f"Local run  {run_dir}", flush=True)

    source = run_dir / "item-definition.json"
    source.write_bytes(item)
    item_hash = hashlib.sha256(item).hexdigest()

    inventory_path = run_dir / "asset-candidates.json"
    inventory = run_job(source, inventory_path, verbose, "inventory")
    declared = json.loads(item)["item_definition"]["functions"]
    _validate_inventory(inventory_path, inventory, item_hash, {fn["function_id"] for fn in declared})

    consolidated_path = run_dir / "consolidated-inventory.json"
    consolidated = run_job(inventory_path, consolidated_path, verbose, "consolidate")
    inventory_hash = hashlib.sha256(inventory_path.read_bytes()).hexdigest()
    _validate_consolidated(consolidated, item_hash, inventory_hash)

    run_stage2(run_dir, verbose)
    return run_dir


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Stage 2 from a saved Stage 1 directory.")
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--resume-from", type=Path, help="Retry unfinished assets from this Stage 2 database.")
    args = parser.parse_args()
    try:
        run_stage2(args.run_dir.resolve(), resume_from=args.resume_from)
    except (ValueError, RuntimeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Stage 2 failed: {error}\n")
