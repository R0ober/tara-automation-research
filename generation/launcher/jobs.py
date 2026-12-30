"""The three Minerva jobs, and the files each one produces.

The launcher writes the job's ``operation`` name into the upload, and
experiments/demo/pipeline/job.sh picks the command to run from it. Keep the
operation names and output file names in both places in sync.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class JobSpec:
    """What the launcher needs to know about one kind of job."""

    operation: str  # The name job.sh switches on.
    outputs: tuple[str, ...]  # Files the job writes to its output/ folder.
    slurm_options: tuple[str, ...] = ()  # Extra sbatch options on top of job.sh's #SBATCH lines.
    keep_partial_output: bool = False  # Download the output even if the job fails.


# Stage 1a: propose asset candidates for every function. The file is saved
# after every function, so a failed job still has useful partial results.
INVENTORY_JOB = JobSpec(
    operation="inventory",
    outputs=("asset-candidates.json",),
    keep_partial_output=True,
)

# Stage 1b: group the candidates into assets.
CONSOLIDATE_JOB = JobSpec(
    operation="consolidate",
    outputs=("consolidated-inventory.json",),
)

# Stage 2: threat scenarios for every asset. Needs a bigger GPU and more time.
SCENARIOS_JOB = JobSpec(
    operation="scenarios",
    outputs=("scenarios.db", "threat-scenarios.json"),
    slurm_options=("--gres=gpu:L40s:1", "--time=04:00:00", "--job-name=tara-scenarios"),
)


ATTACK_PATH_JOB = JobSpec(
    operation="attack_paths",
    outputs=("scenarios.db", "attack-trees.json"),
    slurm_options=("--gres=gpu:L40s:1", "--time=04:00:00", "--job-name=tara-attack-paths"),
    keep_partial_output=True,
)

RISK_JOB = JobSpec(
    operation="risk_treatment",
    outputs=("tara-report.json",),
    slurm_options=("--gres=gpu:L40s:1", "--time=04:00:00", "--job-name=tara-risk"),
)