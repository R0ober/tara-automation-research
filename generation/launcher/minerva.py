"""Talk to the Minerva cluster: upload a job, submit it to Slurm, wait, and download.

This module only moves files and polls Slurm. It knows nothing about TARA.
SSH settings come from infrastructure/minerva/submit.py (see its README).
"""

import shlex
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from generation.launcher import jobs
from infrastructure.minerva import submit

GENERATION = Path(__file__).resolve().parents[1]
JOB_SCRIPT = GENERATION / "experiments/demo/pipeline/job.sh"
IMAGE = JOB_SCRIPT.with_name("client.sif")

# Slurm states that mean "not finished yet". Any other state is final.
ACTIVE_SLURM_STATES = {
    "PENDING", "RUNNING", "CONFIGURING", "COMPLETING", "SUSPENDED",
    "RESIZING", "REQUEUED", "REQUEUE_HOLD", "SIGNALING", "STAGE_OUT",
}  # fmt: skip
POLL_INTERVAL_S = 15
# Slurm accounting can lag behind a new job. Give up after this many polls without a record.
MAX_MISSING_POLLS = 20
# Extra sbatch options for every job, for example ["--exclude=europa"] while a node is broken.
EXTRA_SLURM_OPTIONS: list[str] = []


@dataclass(frozen=True)
class RemoteRun:
    """A submitted job and its folder on Minerva."""

    dir: str
    job_id: str

    @property
    def output_path(self) -> str:
        return f"{self.dir}/output"

    @property
    def log_path(self) -> str:
        return f"{self.dir}/slurm-{self.job_id}.log"


def ssh(command: str) -> str:
    """Runs a shell command on Minerva and returns its output."""
    return subprocess.check_output(["ssh", *submit.SSH_OPTIONS, "minerva", command], text=True)


def scp_download(remote_file: str, local_target: Path, *, check: bool = True) -> bool:
    """Downloads one file from Minerva.

    The file is downloaded to ``<target>.part`` first and renamed when done,
    so ``local_target`` is never half-written.

    Returns:
        True if the file was downloaded. False if it failed and ``check`` is false.

    Raises:
        subprocess.CalledProcessError: If the download fails and ``check`` is true.
    """
    temp_file = local_target.with_suffix(f"{local_target.suffix}.part")
    process = subprocess.run(["scp", *submit.SSH_OPTIONS, f"minerva:{remote_file}", str(temp_file)], check=check)
    if process.returncode != 0:
        temp_file.unlink(missing_ok=True)
        return False
    temp_file.replace(local_target)
    return True


def submit_job(job: jobs.JobSpec, sources: list[Path], verbose: bool) -> RemoteRun:
    """Uploads the input files, the client image and job.sh, then submits the job.

    Args:
        job: Which job to run.
        sources: Input files. They keep their names in the job's input/ folder.
        verbose: Show every file transfer.
    """
    remote_dir = submit.create_run_directory()
    print(f"Run files  minerva:{remote_dir}", flush=True)

    with tempfile.TemporaryDirectory() as staging_dir:
        staging = Path(staging_dir)
        for source in sources:
            shutil.copyfile(source, staging / source.name)
        (staging / "operation").write_text(job.operation)
        submit.upload_job(remote_dir, IMAGE, staging, JOB_SCRIPT, verbose)

    job_id = submit.submit_job(remote_dir, options=(*job.slurm_options, *EXTRA_SLURM_OPTIONS))
    print(f"Submitted  Slurm job {job_id} for {job.operation}", flush=True)
    return RemoteRun(dir=remote_dir, job_id=job_id)


def parse_job_state(sacct_output: str, job_id: str) -> str | None:
    """Finds the state of ``job_id`` in ``sacct -P -o JobIDRaw,State`` output.

    Returns:
        A state such as ``COMPLETED`` (without details like "by 123" or a
        trailing "+"), or ``None`` if the job is not listed yet.
    """
    states = dict(row.split("|", 1) for row in sacct_output.splitlines() if "|" in row)
    raw = states.get(job_id)
    if not raw:
        return None
    return raw.split()[0].rstrip("+")


def wait_for_job(job_id: str) -> str:
    """Polls Slurm until the job reaches a final state, and returns that state.

    Raises:
        RuntimeError: If Slurm has no record of the job for too long.
    """
    query = shlex.join(["sacct", "-X", "-n", "-P", "-j", job_id, "-o", "JobIDRaw,State"])
    missing_polls = 0

    while True:
        state = parse_job_state(ssh(query), job_id)
        if state is None:
            missing_polls += 1
            if missing_polls >= MAX_MISSING_POLLS:
                raise RuntimeError(f"Slurm accounting has no record for job {job_id}.")
        elif state not in ACTIVE_SLURM_STATES:
            return state
        else:
            missing_polls = 0

        time.sleep(POLL_INTERVAL_S)
