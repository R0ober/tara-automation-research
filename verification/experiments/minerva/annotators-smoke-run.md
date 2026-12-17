# Smoke-test the cross-check annotators

This is a checklist for one person to check that the two cross-check
annotator models run on Minerva before the real cross-check. Each model
annotates two v1 dev cases, and you send the results back. No labels are
compared in this run.

The annotators are Qwen2.5-14B-Instruct and Mistral-Small-3.2-24B-Instruct,
both Q4_K_M. They label the hand-written and template cases blind later
([cross-check](../../README.md#cross-check-the-s-and-l-labels)). The smoke run
answers four questions:

- Does each model fit on one L4 GPU (24 GB) with a 32,768-token context?
- How many prompt tokens does the largest case take with each model's
  tokenizer? The prompt could use at most 32,768 − 4,096 = 28,672 at
  the time of the smoke run.
- Does each model answer in the finding format, or give `invalid_output`?
- How long does one case take?

The smoke run is done. Both models fit on an L4. After it, the output limit
went up to 8,192 tokens and Mistral moved to an L40S. The real run follows
[annotators-crosscheck-run.md](annotators-crosscheck-run.md).

## Before you start

Do "Before you start" and step 1 (generate v1) of
[v1-dev-run.md](v1-dev-run.md). Use the branch named there. Run every
command from the repository root with the virtual environment active.

## 1. Download the models (once)

Check whether your account already has the files:

```bash
ssh minerva ls ~/tara-demo/model-inference/assets/
```

The job needs these five files. Each weight file starts with its pinned
revision; see `annotate/annotators.json`.

- `b466e1f8c07172155743e8e1307507d8a4f91fbd-qwen2.5-14b-instruct-q4_k_m-00001-of-00003.gguf`,
  and the parts `00002` and `00003`
- `b750ec2299225e492f1bd27cab88a0a595fa848f-Mistral-Small-3.2-24B-Instruct-2506-Q4_K_M.gguf`
- `llama-cli-b12648-cuda.sif`

If any is missing, submit the prepare job. It skips files that already
exist and checks the SHA-256 of each download:

```bash
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/prepare-annotators/job.yaml
```

It downloads about 23 GB. `ssh minerva 'squeue --me'` shows the job while
it runs. When it has left the list, read its log:

```bash
ssh minerva tail -3 REMOTE_RUN_DIR/slurm.log
```

`REMOTE_RUN_DIR` is the path after `minerva:` in the `Remote run directory:`
line that `submit.py` printed. The last line must be
`Annotator weights and CUDA image ready in ...`.

## 2. Check the GPU names

The jobs ask for `--gres=gpu:L4:1` (`annotate/job.sh`) and
`--gres=gpu:L40s:1` (`annotate/job-l40s.sh`) on the `long` partition. Check
that Minerva uses these names:

```bash
ssh minerva "sinfo -p long -o '%P %G' | sort -u"
```

The output must list `gpu:L4` and `gpu:L40s`; Slurm names are
case-sensitive. If the L4 name differs, or `long` has no L4, stop and send
back the output. Do not change the job files yourself.

## 3. Pick the two cases

Take the largest dev case and one `ota-adas` case, as in the v1 dev run:

```bash
big=$(for d in verification/datasets/v1/dev/cases/c-*; do
  echo "$(cat "$d"/* | wc -c) $(basename "$d")"
done | sort -n | tail -1 | awk '{print $2}')
ota=$(grep -l '"TS-OTA-' verification/datasets/v1/dev/cases/c-*/tara.json \
  | head -1 | xargs dirname | xargs basename)
echo "$big $ota"
```

Steps 4 and 5 use `$big` and `$ota`, so run them in the same terminal.

## 4. Run Qwen on an L4

```bash
python verification/experiments/minerva/annotate/stage_annotate.py \
  --annotator qwen --run-id qwen-smoke-1 \
  --dataset verification/datasets/v1 --cases "$big,$ota"
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/annotate/job.yaml \
  --input-dir verification/build/minerva-annotate-input
```

`submit.py` prints the remote run directory and the job ID; keep both. When
the job has left `ssh minerva 'squeue --me'`, fetch it:

```bash
run='minerva:REMOTE_RUN_DIR'
r=verification/runs/minerva/qwen-smoke-1
mkdir -p $r
scp -r "$run/output" $r/
scp "$run/slurm.log" $r/
```

Then make the checks in [step 6](#6-check-each-run).

## 5. Run Mistral on an L4

Mistral needs about 19.5 GiB with a 32k context, close to what an L4 has.
Try the plain run first:

```bash
python verification/experiments/minerva/annotate/stage_annotate.py \
  --annotator mistral --run-id mistral-smoke-1 \
  --dataset verification/datasets/v1 --cases "$big,$ota"
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/annotate/job.yaml \
  --input-dir verification/build/minerva-annotate-input
```

Fetch it as in step 4, into `verification/runs/minerva/mistral-smoke-1`.

The model does not fit if `slurm.log` says `Model server did not become
ready`, or if `output/server.log` shows `out of memory`, or fewer layers
offloaded than the model has, or `n_ctx_slot` below 32768. A failure after
the server was ready (`output/timing.json` exists) is not a memory problem:
report it with its `slurm.log` and stop. If the model does not fit, try
again, in this order, and stop at the first run that works:

1. An 8-bit KV cache on an L4: stage with `--kv-q8` and run ID
   `mistral-smoke-2`, and submit with `annotate/job.yaml`.
2. An L40S: stage without `--kv-q8` and with run ID `mistral-smoke-3`, and
   submit with `annotate/job-l40s.yaml`.

The real cross-check later uses the same setup as the first run that worked,
so report which one it was.

## 6. Check each run

Paths are under `verification/runs/minerva/RUN_ID/`. `RUN_ID` is the run
ID of the run, such as `qwen-smoke-1`.

| File | Check |
|---|---|
| `slurm.log` | no error at the end |
| `output/server.log` | `n_ctx_slot = 32768`, and a line `offloaded N/N layers to GPU` with both numbers equal |
| `output/runs/RUN_ID/summary.json` | note `status_counts`, `suspected_truncation_cases` and `tokens.max_prompt_tokens` |
| `output/runs/RUN_ID/cases/*/status.json` | note the top-level `latency_s`; for status `error`, note `error` |
| `output/gpu-usage.csv` | note the highest `memory.used` |
| `output/timing.json` | note `server_load_s` |

Status `error` with `ContextLimitError` or `ContextExceededError` means the
largest case does not fit in the context with this model's tokenizer.
Report it; do not change the configs. Status `invalid_output` means the
model answered, but not in the finding format; note how many.

## What to send back

Send the run directories as one archive. Do not commit them.

```bash
tar czf annotators-smoke.tgz -C verification/runs/minerva \
  $(cd verification/runs/minerva && find . -maxdepth 1 \( -name 'qwen-smoke-*' -o -name 'mistral-smoke-*' \))
```

With the archive, write down for each run:

1. the run ID, the GPU type and whether `--kv-q8` was used;
1. the job ID and the remote run directory;
1. `status_counts` and `suspected_truncation_cases`;
1. `tokens.max_prompt_tokens` and on which case;
1. `latency_s` of each case and `server_load_s`;
1. the highest GPU memory used;
1. the commit you ran, and anything that went wrong, with its `slurm.log`.
