# Run Maintenance Pi Agent on Minerva

This setup runs the existing `maintenance` Pi agent (`scripts/pi.sh`, `.pi/extensions/tara-maintenance/`, and `experiments/pi_smoke.py`) on Chalmers Minerva against a local `llama.cpp` server.

## Prerequisites

1. Configure Minerva SSH access as described in [infrastructure/minerva/README.md](../../../infrastructure/minerva/README.md).
2. Ensure the shared CUDA `llama.cpp` runtime and GGUF weights exist on Minerva (if not already prepared by the Generation demo):

```bash
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/prepare-assets/job.yaml
```

## Build the Maintenance Pi container

From the **repository root**, build `maintenance-pi.sif` once (and rebuild after changing `maintenance/` or `shared/`):

```bash
apptainer build maintenance/experiments/minerva/maintenance-pi.sif maintenance/experiments/minerva/maintenance-pi.def
```

The image pre-installs Node.js 22, Python 3, and `@earendil-works/pi-coding-agent@1.5.2` so compute nodes do not require outbound `npx` downloads. Local `.env`, `.venv/`, `data/`, and `output/` directories are excluded from the image.

## Submit the job

From the **repository root**:

```bash
python3 infrastructure/minerva/submit.py --job-yaml maintenance/experiments/minerva/job.yaml
```

Optional Slurm environment overrides (for example via `sbatch --export`):

- `MINERVA_SCENARIO`: `synthetic` (default) or `nvd`
- `MINERVA_RUNS`: number of independent Pi sessions (default `1`)
- `MINERVA_ASSETS_DIR`: directory containing `llama-cli-b12648-cuda.sif` and GGUF weights (default `~/tara-demo/model-inference/assets`)
- `MINERVA_MODEL_FILE`: GGUF filename inside `MINERVA_ASSETS_DIR`
- `MINERVA_MODEL_ID`: model alias passed to `llama serve` and Pi `models.json`
- `MINERVA_CTX_SIZE`: context window size per slot (default `32768`)
- `MINERVA_PARALLEL`: number of llama.cpp server slots (default `1`). The NVD
  scenario prompt reaches about 16k tokens with the current tool set, so a single
  slot is required for the 32k window to apply to one request.

## Container enrichment job

`enrichment.yaml` runs the deterministic reviewer with KEV, EPSS, and
relationship context. It needs no GPU and no model assets.

```bash
apptainer build --force maintenance/experiments/minerva/maintenance-pi.sif maintenance/experiments/minerva/maintenance-pi.def
python3 infrastructure/minerva/submit.py --job-yaml maintenance/experiments/minerva/enrichment.yaml
```

The job uses `config/maintenance.container.json`, which resolves the TARA,
architecture, change set, six enrichment inputs, the dataset manifest, and both
retrieval dates relative to `/app/maintenance`. It writes
`output/nvd-enrichment-report.json` and exits non-zero unless the summary is
8/5/3/0, `priority_order` lists all eight records, and 24 relationship paths are
resolved.

Observed on 2026-12-07, Slurm job 318166: completed, self-check passed.

The image copies `maintenance/experiments` from disk, so the gitignored
`datasets/enrichment/raw/` files are baked in when present. Run
`experiments/enrichment_fetch.py` before building on a fresh clone.

## Inspect results

Replace `/path/to/your/run` with the remote run directory printed by `submit.py`:

```bash
ssh minerva 'cat /path/to/your/run/output/pi-example-experiment/summary.json'
ssh minerva 'cat /path/to/your/run/output/example-pi-report.json'
```

If the server or Pi run fails, inspect `slurm-<jobid>.log` and `output/server.log` in the remote run directory.

## NVD demo job

`job-nvd.yaml` runs the NVD scenario against the 14B model with one server slot and
a 32k context window. The parameters are stored in `job-nvd.sh`, so no environment
override is needed:

```bash
python3 infrastructure/minerva/submit.py --job-yaml maintenance/experiments/minerva/job-nvd.yaml
```

`job-nvd.sh` mirrors `job.sh` with a different default configuration; keep the two
in sync when the job body changes. For a one-off run, override any value with
`sbatch --export`, for example `MINERVA_MODEL_FILE` or `MINERVA_RUNS`.

## Container test job

`tests.yaml` runs the Python and Node suites on a Minerva compute node inside the
same image that runs the agent. It needs no GPU and no model assets.

```bash
apptainer build --force maintenance/experiments/minerva/maintenance-pi.sif maintenance/experiments/minerva/maintenance-pi.def
python3 infrastructure/minerva/submit.py --job-yaml maintenance/experiments/minerva/tests.yaml
```

The job writes `output/python-tests.txt` and `output/node-tests.txt` into the run
directory and prints the tails to the Slurm log.

## Observed runs

`demo-runs.json` records the agent runs executed on Minerva, including the two
failed attempts and their causes; `test-runs.json` records the container test
jobs and the environment assumptions they exposed. Rebuild the image from the recorded commit
before comparing results.
