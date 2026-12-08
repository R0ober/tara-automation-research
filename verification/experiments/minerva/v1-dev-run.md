# Run reviewer A on the v1 dev split

This is a checklist for one person to run LLM reviewer A with Gemma 3 27B on
the 43 cases of the v1 dev split and send the results back. It runs two
Minerva jobs: a smoke run on two cases, then the full run. The details of
each command are in [README.md](README.md); this page gives the order, the
checks and what to send back.

The run answers three questions before v1 is frozen:

- How long does one case take on one L40S?
- Does any case come close to the 32,768-token context, or get truncated?
- What recall does reviewer A reach on the M-tier defects of v1?

The results are a reference only. v1 is not frozen yet, so they are not
compared with later runs.

## What runs where

| Step | Where | GPU |
|---|---|---|
| Generate v1, build the upload bundle | your laptop | no |
| Download the model (once per account) | Minerva, `prepare-gemma` job | no |
| Serve Gemma and review the cases | Minerva, `job.yaml` job | 1 L40S |
| Fetch the results and evaluate them | your laptop | no |

Labels stay on your laptop. The bundle holds the dev cases without their
labels; `stage.py` deletes a bundle that holds a label file.

## Before you start

1. You have Minerva access, and `ssh minerva hostname` prints `minerva`
   without a password. Set up SSH as described in
   [infrastructure/minerva/README.md](../../../infrastructure/minerva/README.md).
1. You are connected to the Chalmers network or VPN.
1. You have Python 3.10 or later.
1. Check out the branch and install the package and the launcher's one
   dependency (PyYAML). Run from the repository root:

   ```bash
   git fetch origin
   git checkout verification/minerva-runs
   git pull
   python3 -m venv verification/.venv
   verification/.venv/bin/pip install -e 'verification[dev]'
   verification/.venv/bin/pip install -r infrastructure/minerva/requirements.txt
   source verification/.venv/bin/activate
   ```

   Note the commit (`git rev-parse --short HEAD`); you send it back. Do not
   edit files under `verification/src` or `verification/configs` before
   staging: `run.json` records whether they were changed.

All later commands run from the repository root with the virtual
environment active.

## 1. Generate v1

```bash
python -m tara_verification.injection --repo . \
  --config verification/configs/dataset-v1.json --out verification/datasets/v1
```

Two warnings are expected: the patches `C8-OTA-02-gateway-image` and
`benign-BRK-01-access-wording` are not selected. If `verification/datasets/v1` already exists,
the command stops with "not empty; pass --overwrite"; keep the existing
dataset or add `--overwrite`.

Check the dev split:

```bash
ls verification/datasets/v1/dev/cases | wc -l
```

It should print `43`. Do not commit `verification/datasets/v1`.

## 2. Download the model (once)

Check whether your account already has the files:

```bash
ssh minerva ls ~/tara-demo/model-inference/assets/
```

Skip this step if the list holds both
`f94c25afed0072339c5fa3b705a7b4222afe5f62-gemma-3-27b-it-Q4_K_M.gguf` and
`llama-cli-b12648-cuda.sif`. Otherwise submit the prepare job:

```bash
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/prepare-gemma/job.yaml
```

The job downloads about 16.5 GB. Wait until it has left `squeue --me`, then
read its log in the remote run directory that `submit.py` printed:

```bash
ssh minerva tail -3 REMOTE_RUN_DIR/slurm.log
```

`REMOTE_RUN_DIR` is that directory: the path after `minerva:` in the
`Remote run directory:` line. The last line must be
`Gemma 3 27B weights and CUDA image ready in ...`.

## 3. Smoke run: two cases

The smoke run takes the largest dev case, whose prompt is closest to the
context limit, and one `ota-adas` case. Case IDs change whenever the dataset
is regenerated with other code, so look them up:

```bash
big=$(for d in verification/datasets/v1/dev/cases/c-*; do
  echo "$(cat "$d"/* | wc -c) $(basename "$d")"
done | sort -n | tail -1 | awk '{print $2}')
ota=$(grep -l '"TS-OTA-' verification/datasets/v1/dev/cases/c-*/tara.json \
  | head -1 | xargs dirname | xargs basename)
echo "$big $ota"
```

It prints two case IDs. Stage them and submit:

```bash
python verification/experiments/minerva/stage.py \
  --run-id gemma3-27b-v1-smoke-1 --cases "$big,$ota"
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/job.yaml \
  --input-dir verification/build/minerva-input
```

`submit.py` prints the remote run directory and the job ID; keep both.
`ssh minerva 'squeue --me'` shows the job while it runs. When it has
finished, fetch it:

```bash
run='minerva:REMOTE_RUN_DIR'
r=verification/runs/minerva/gemma3-27b-v1-smoke-1
mkdir -p $r
scp -r "$run/output" $r/
scp "$run/slurm.log" $r/
```

Check these files. Paths are under
`verification/runs/minerva/gemma3-27b-v1-smoke-1/`.

| File | Check |
|---|---|
| `output/runs/gemma3-27b-v1-smoke-1/summary.json` | `status_counts.error` is 0, `suspected_truncation_cases` is empty; note `tokens.max_prompt_tokens` |
| `output/runs/gemma3-27b-v1-smoke-1/cases/*/status.json` | note the top-level `latency_s` (seconds for the case, retry included) |
| `output/server.log` | `n_ctx_slot = 32768`, and a line `offloaded N/N layers to GPU` with both numbers equal |
| `output/timing.json` | note `server_load_s`, `dev_start` and `dev_end` |

Stop and send the smoke results back instead of starting the full run if
any of these holds:

- a case has status `error`. Its `status.json` has the reason in `error`:
  `ContextLimitError` (the reviewer refused the case before sending it) or
  `ContextExceededError` (the server refused it);
- a case has `suspected_truncation` true;
- `tokens.max_prompt_tokens` is above 26,000. The prompt may use at most
  32,768 − 4,096 = 28,672 tokens, because 4,096 are kept for the output;
- a case's `latency_s` is above 140 seconds. 43 cases would then take
  over 100 minutes, too close to the 2-hour limit of `job.sh` with the
  model load.

A case with status `invalid_output` (the model answered, but not in the
finding format) is not a reason to stop; note how many.

## 4. Full run: all 43 dev cases

Staging replaces `verification/build/minerva-input/`. Leave out `--cases`:

```bash
python verification/experiments/minerva/stage.py --run-id gemma3-27b-v1-dev-t0
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/job.yaml \
  --input-dir verification/build/minerva-input
```

The earlier v0 run took about 36 seconds per case, so expect about 25
minutes of reviewing plus the model load. Fetch it with the new remote run
directory:

```bash
run='minerva:REMOTE_RUN_DIR'
r=verification/runs/minerva/gemma3-27b-v1-dev-t0
mkdir -p $r
scp -r "$run/output" $r/
scp "$run/slurm.log" $r/
```

Make the same checks as for the smoke run.

## 5. Evaluate on your laptop

v1 holds a clean case for each system, so no clean run is needed:

```bash
r=verification/runs/minerva/gemma3-27b-v1-dev-t0
python -m tara_verification.evaluation \
  --labels verification/datasets/v1/labels \
  --run $r/output/runs/gemma3-27b-v1-dev-t0 \
  --out $r/eval
```

This writes `eval/metrics.json` and `eval/report.md`.

## What to send back

Send the two run directories as one archive. Do not commit them; `runs/` is
not tracked.

```bash
tar czf gemma3-27b-v1-dev.tgz -C verification/runs/minerva \
  gemma3-27b-v1-smoke-1 gemma3-27b-v1-dev-t0
```

With the archive, write down:

1. the commit you ran (step "Before you start");
1. the two job IDs and the remote run directories;
1. `tokens.max_prompt_tokens` from each `summary.json`, and on which case;
1. the time per case: mean and slowest `latency_s` of the cases, and
   `server_load_s` from `timing.json`;
1. `status_counts` and `suspected_truncation_cases` from `summary.json`;
1. anything that went wrong, with the job's `slurm.log`.
