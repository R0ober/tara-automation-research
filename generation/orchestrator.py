"""Run the two Stage 1 jobs on Minerva after TARAV approves the item."""

from dataclasses import dataclass
import hashlib
import json
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from infrastructure.minerva import submit  # noqa: E402

JOB = ROOT / "generation/experiments/demo/stage1/job.sh"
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


def _stage_and_submit(source: Path, destination_name: str, verbose: bool) -> RemoteRun:
    remote_dir = submit.create_run_directory()
    print(f"Run files  minerva:{remote_dir}", flush=True)

    with tempfile.TemporaryDirectory() as staging_dir:
        (Path(staging_dir) / source.name).write_bytes(source.read_bytes())
        submit.upload_job(remote_dir, IMAGE, Path(staging_dir), JOB, verbose)

    job_id = submit.submit_job(remote_dir)
    print(f"Submitted  Slurm job {job_id} for {destination_name}", flush=True)
    return RemoteRun(dir=remote_dir, job_id=job_id)


def _save_failure_checkpoint(run: RemoteRun, destination: Path) -> None:
    if destination.name != "asset-candidates.json":
        return
    checkpoint = destination.with_name("asset-candidates.partial.json")
    if _scp_download(f"{run.output_path}/{destination.name}", checkpoint, check=False):
        print(f"Downloaded checkpoint {checkpoint}", flush=True)


def run_job(source: Path, destination: Path, verbose: bool) -> dict:
    """Stage one input, wait for Slurm completion, and download the JSON output."""
    run = _stage_and_submit(source, destination.name, verbose)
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


def run_pipeline(item: bytes, output_root: Path, verbose: bool = False) -> Path:
    """Run inventory and consolidation jobs and return the local handoff directory."""
    if not IMAGE.is_file():
        raise ValueError(
            f"Missing {IMAGE}. From generation/experiments/demo run: "
            "apptainer build stage1/client.sif propose-asset/propose-asset.def"
        )

    output_root.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix="stage1-", dir=output_root)).resolve()
    print(f"Local run  {run_dir}", flush=True)

    source = run_dir / "item-definition.json"
    source.write_bytes(item)
    item_hash = hashlib.sha256(item).hexdigest()

    inventory_path = run_dir / "asset-candidates.json"
    inventory = run_job(source, inventory_path, verbose)
    declared = json.loads(item)["item_definition"]["functions"]
    _validate_inventory(inventory_path, inventory, item_hash, {fn["function_id"] for fn in declared})

    consolidated_path = run_dir / "consolidated-inventory.json"
    consolidated = run_job(inventory_path, consolidated_path, verbose)
    inventory_hash = hashlib.sha256(inventory_path.read_bytes()).hexdigest()
    _validate_consolidated(consolidated, item_hash, inventory_hash)

    print(f"Stage 2 inputs ready in {run_dir}", flush=True)
    return run_dir
