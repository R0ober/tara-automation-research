# Run LLM reviewer A on Minerva

These scripts run reviewer A with Gemma 3 27B on a Minerva GPU and bring the
run records back for local evaluation. One Slurm job starts `llama-server`
from the llama.cpp CUDA image, runs the reviewer against it with the host
`python3` (standard library only), and stops the server.

Labels never leave your laptop. The upload bundle holds the reviewer code, the
context and cases of one split (dev by default, the clean case among them)
and the model config.
Scoring happens locally.

For the first run on v1 dev, follow the checklist in
[v1-dev-run.md](v1-dev-run.md).

Set up SSH and the launcher first: see
[infrastructure/minerva/README.md](../../../infrastructure/minerva/README.md).
All commands below run from the repository root.

## 1. Prepare the model (once)

```bash
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/prepare-gemma/job.yaml
```

The job downloads `ggml-org/gemma-3-27b-it-GGUF` (`gemma-3-27b-it-Q4_K_M.gguf`,
16,546,404,736 bytes) at revision `f94c25afed0072339c5fa3b705a7b4222afe5f62`
into `~/tara-demo/model-inference/assets/`, checks its SHA-256
(`edc9aff4d811a285b9157618130b08688b0768d94ee5355b02dc0cb713012e15`), and
pulls the llama.cpp CUDA image at the same digest as the generation group's
`prepare-assets` job. No Hugging Face token is needed. It skips files that
already exist.

## 2. Stage the upload bundle

```bash
python verification/experiments/minerva/stage.py \
  --run-id gemma3-27b-v1-smoke-1 --cases CASE_IDS
```

`CASE_IDS` is a comma-separated list of case IDs of the split. For a first
smoke run, take one or two cases including the largest: its prompt is
closest to the context limit. Leave out `--cases` for a full run.

| Option | Meaning |
|---|---|
| `--run-id` | run ID (required) |
| `--split` | `dev` (default) or `test`; `test` needs a frozen dataset and committed code |
| `--cases` | comma-separated case IDs of the split; default all |
| `--with-clean` | also review the canonical clean baseline; only for older datasets without a clean case (refused otherwise) |
| `--clean-run-id` | run ID of the clean run; default `<run-id>-clean` |
| `--dataset` | dataset directory; default `verification/datasets/v1` (committed and frozen, see the [verification README](../../README.md#generate-a-defect-dataset)) |
| `--prompt-version` | system prompt of the staged reviewer (A or B), `v1` (default) or `v2`; recorded in `run.json` and passed to the reviewer by `job.sh` |
| `--source-run` | stage reviewer B instead of A: B checks the findings of this local reviewer A run directory (see below) |
| `--config` | model config; default `verification/configs/minerva-gemma3-27b.json`; reviewer B uses `minerva-gemma3-27b-b.json` |

The bundle is written to `verification/build/minerva-input/` (not committed):

```
src/tara_verification/      reviewer code
data/<split>/context/
data/<split>/cases/<case_id>/  tara.json, and the case's own context files if it has them
data/clean/tara.json        with --with-clean
configs/minerva-gemma3-27b.json
run.json                    run IDs, split, cases, clean run on/off, code commit,
                            SHA-256 of the dataset manifest
```

`stage.py` stages the dev split unless you pass `--split test`. It stages the
test split only from a frozen dataset. Every file must match the SHA-256 that
the manifest records, and the dataset must be committed with no local
changes. The manifest must name the baseline tags, clean code and the
committed dataset configuration. The reviewer code and configs must be
committed too. Tune prompts on dev only (ADR 0002).

After writing, `stage.py` checks the bundle and deletes it if any of these
is found:
- a path with a `labels` directory;
- a `manifest.json` or a `rejected.jsonl`;
- evaluation output (`metrics.json`, `report.md`);
- a JSON file with a top-level `defects` key.

### Reviewer B

```bash
python verification/experiments/minerva/stage.py \
  --run-id gemma3-27b-v1-dev-a2b1-r1 \
  --source-run verification/runs/postfilter/<a_run_id>-f13a \
  --config verification/configs/minerva-gemma3-27b-b.json --prompt-version v2
```

The source run is a reviewer A run that was fetched and possibly
post-filtered, or a rule reviewer run (`verification/runs/rules-v1-dev`). Its cases become the staged cases, and each staged TARA must
have the hash that the source run recorded. Only `config.json` and, per
case, `findings.json`, `evidence.json` and `status.json` are copied, to
`source/<source_run_id>/`. Requests, responses, prompts, `postfilter.json`
and evaluation folders stay on the laptop. `run.json` gets
`"reviewer": "b"`, and `job.sh` then runs
`python -m tara_verification.review.llm.verify` instead of reviewer A.

## 3. Submit

```bash
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/job.yaml \
  --input-dir verification/build/minerva-input
ssh minerva 'squeue --me'
```

Keep the remote run directory and job ID that the launcher prints.

The job asks for one L40S (`--partition=long --gres=gpu:L40s:1`, 4 CPUs,
32 GB RAM). Its time limit is `02:00:00`, a first guess for the 43 v1 dev
cases. After the first full run, set `#SBATCH --time` in `job.sh` from its
`timing.json`, with 50% headroom. The `short` partition stops jobs at 30
minutes, so use `long`.

`llama-server` runs with these settings:

| Argument | Why |
|---|---|
| `--ctx-size 32768` | one case is about 23,800 input tokens |
| `--parallel 1` | the server splits the context across slots; one slot gets all of it |
| `--repeat-penalty 1.0` | no penalty on the repeated tokens of JSON output |
| `--jinja` | the model's own chat template (Gemma 3 merges the system message into the first user message) |
| `--gpu-layers 99` | the whole model on the GPU |
| `--temp 0` | greedy decoding; the request also sets temperature 0 and seed 295 |

The model alias `gemma-3-27b-it` must equal `model` in
`verification/configs/minerva-gemma3-27b.json`. The job picks a free port and
passes it to the reviewer with `--base-url`.

## 4. Fetch the results

```bash
run='minerva:/data/users/<cid>/tara-demo/run-...'   # printed by submit.py
mkdir -p verification/runs/minerva/gemma3-27b-v1-smoke-1
scp -r "$run/output" verification/runs/minerva/gemma3-27b-v1-smoke-1/
scp "$run/slurm.log" verification/runs/minerva/gemma3-27b-v1-smoke-1/
```

Keep the job's layout; do not flatten it. The reviewer run records then sit
one level down, next to the job artefacts that describe them:

```
verification/runs/minerva/<run_id>/
  slurm.log
  output/
    runs/<run_id>/            dev run record (pass this to --run)
    runs/<clean_run_id>/      clean run record, with --with-clean (pass to --clean-run)
    runtime.json, server.log, ...
  eval/                       written by the evaluation (step 5)
```

`output/` contains:

| Path | Content |
|---|---|
| `runs/<run_id>/` | reviewer run record (config, per-case request, response, findings, evidence, status; summary) |
| `runtime.json` | model file, revision and SHA-256, image, GPU, server arguments, the full `/props` answer (server defaults), load time |
| `server.log` | llama-server log: check the per-slot context (`n_ctx_slot`) and GPU offload |
| `server-props.json` | the server's `/props` answer |
| `gpu.csv`, `gpu-usage.csv`, `gpu-apps.csv` | the allocated GPU only (nodes are shared): model, memory and utilisation every 10 s, processes after loading |
| `nvidia-smi-*.txt` | `nvidia-smi` before loading, after loading, at the end |
| `assets.sha256` | SHA-256 of the weights and the image, computed in the job |
| `timing.json` | job, server and reviewer start and end times |

Each run's `config.json` holds `runtime.json` under `runtime`. Each case's
`status.json` holds the server token counts per call, the local estimate, and
`suspected_truncation` with its reasons: an output that stopped at
`max_tokens` (`finish_reason` `length`), too few prompt tokens, or a full
context. Stop and investigate any run with a suspected truncation or a
`ContextExceededError`.

## 5. Evaluate locally

```bash
python -m tara_verification.evaluation \
  --labels verification/datasets/v1/labels \
  --run verification/runs/minerva/<run_id>/output/runs/<run_id> \
  --out verification/runs/minerva/<run_id>/eval
```

For an older dataset without a clean case, staged with `--with-clean`, add
`--clean-run verification/runs/minerva/<run_id>/output/runs/<clean_run_id>`.

For example, for the first full run, on the older v0 dataset:

```bash
r=verification/runs/minerva/gemma3-27b-v0-dev-t0
python -m tara_verification.evaluation \
  --labels verification/datasets/v0/labels \
  --run $r/output/runs/gemma3-27b-v0-dev-t0 \
  --clean-run $r/output/runs/gemma3-27b-v0-clean-t0 \
  --out $r/eval
```

The report gives the main metrics (ADR 0001) and, next to them, a field-level
view and a differential view against the clean run (see `evaluation/match.py`).

A dataset that already holds a clean case (every dataset the injector writes
now) needs neither `--with-clean` nor `--clean-run`: the dev run reviews the
clean case, and evaluation refuses a separate clean run next to it.

## Resume or rerun failed cases

A run ID belongs to one set of fixed parameters. To retry failed cases, stage
a bundle with only those cases under a run ID with a suffix (for example
`-r1`) and submit it again. The job does not pass `--resume`. When resuming
locally, the reviewer keeps cases with status `ok` and refuses a different
model file, image, prompt, config or input.

## Cross-check annotators

`annotate/` runs one cross-check annotator, Qwen2.5-14B-Instruct or
Mistral-Small-3.2-24B-Instruct-2506, in one Slurm job. It serves the model
with the same llama.cpp image and settings as reviewer A and runs
`python -m tara_verification.crosscheck annotate` on the blind bundle.

| File | Role |
|---|---|
| `prepare-annotators/job.yaml` | downloads both models once, about 23 GB, and checks their SHA-256 |
| `annotate/annotators.json` | repository, revision, files and SHA-256 of each model, and its config |
| `annotate/stage_annotate.py` | builds `verification/build/minerva-annotate-input/` |
| `annotate/job.yaml` | submits on one L4 |
| `annotate/job-l40s.yaml` | submits on one L40S; Mistral runs here in the cross-check, because it is slow on an L4 |
| `annotate/annotate.sh` | the job body; staging copies it into the bundle |

Stage the blind bundle of `crosscheck export` with `--bundle`. Before the
cross-check cases exist, a smoke run stages a few dev cases with
`--dataset` and `--cases`; follow
[annotators-smoke-run.md](annotators-smoke-run.md). For the real run on
v1, follow [annotators-crosscheck-run.md](annotators-crosscheck-run.md). The
author's decisions are in [crosscheck-v1](crosscheck-v1/README.md).
`--kv-q8` adds an 8-bit KV cache with flash attention
(`-fa on -ctk q8_0 -ctv q8_0`) to fit a model on an L4.

The bundle check of `stage.py` also runs here, and refuses a patch file as
well. The run record has `"reviewer": "annotator"`. Fetch `output/` as in
step 4 and pass the run directories to `crosscheck compare` on your laptop.
