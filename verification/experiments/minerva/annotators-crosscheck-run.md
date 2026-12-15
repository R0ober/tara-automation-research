# Run the cross-check annotators on v1

This is a checklist for one person to run the two cross-check annotators on
the v1 cross-check cases on Minerva and send the results back. The author
compares the runs with the labels on their laptop; no labels leave it.

The smoke run ([annotators-smoke-run.md](annotators-smoke-run.md)) showed
that both models fit on an L4. Two of its results change this run:

- Mistral wrote up to the 4,096-token output limit on one case, so its JSON
  was cut off. Both annotator configs now allow 8,192 output tokens. Both
  keep the same value, because `crosscheck compare` refuses two runs with
  different settings.
- Mistral wrote about 14 tokens per second on the L4, so one case with a
  long answer could take 10 minutes. Mistral therefore runs on an L40S.
  Qwen stays on the L4.

With 8,192 output tokens, a case may use at most 32,768 − 8,192 = 24,576
input tokens. The largest v1 cross-check case is estimated at 24,269, only
307 below the limit. The check uses this local estimate, not the server's
count. A case that does not fit is refused with `ContextLimitError`; it is
never cut. `tests/test_minerva_annotate.py` fails if a change to the prompt
or the cases pushes a case over.

## Round 2

Round 1 ran at commit `c561c95`. The author's decisions on it
(`crosscheck-v1/round-1/`) changed five cases, and removing sentences that
contradicted the injected steps changed the TARA of four more cases. Those
9 cases have new case IDs, so round 2 runs both annotators again on all 21
cases of the new build, with the same configs and prompt.

Follow this checklist on the latest commit of `verification/minerva-runs`,
with `-r2` added to every run ID, run directory and archive name:
`qwen-v1-crosscheck-r2`, `mistral-v1-crosscheck-r2` and
`annotators-crosscheck-r2.tgz`. Keep the round 1 runs; do not overwrite
them.

Both rounds are done; the author's decisions are in
[crosscheck-v1](crosscheck-v1/README.md).

## Before you start

1. Do "Before you start" and step 1 (generate v1) of
   [v1-dev-run.md](v1-dev-run.md), on the latest commit of
   `verification/minerva-runs`. Do not edit files under `verification/src`,
   `verification/configs` or `verification/experiments/minerva` before
   staging: `run.json` records whether they changed.
1. The model files from step 1 of the smoke run must still be in
   `~/tara-demo/model-inference/assets/`.

Run every command from the repository root with the virtual environment
active.

## 1. Write the blind bundle

```bash
python -m tara_verification.crosscheck export --dataset verification/datasets/v1
```

It prints this line:

```text
bundle .../verification/build/crosscheck-input: 21 cases (21 defect, 0 benign)
```

If the count differs, stop and send the line back: your v1 is not the one
the author generated. If `build/crosscheck-input/` already exists and is
not empty, the export refuses it; delete the folder and run it again.

## 2. Run Qwen on an L4

```bash
python verification/experiments/minerva/annotate/stage_annotate.py \
  --annotator qwen --run-id qwen-v1-crosscheck \
  --bundle verification/build/crosscheck-input
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/annotate/job.yaml \
  --input-dir verification/build/minerva-annotate-input
```

Keep the remote run directory and the job ID that `submit.py` prints.

Submit Qwen before you stage Mistral: staging deletes and rewrites
`verification/build/minerva-annotate-input/`.

## 3. Run Mistral on an L40S

Stage without `--kv-q8`:

```bash
python verification/experiments/minerva/annotate/stage_annotate.py \
  --annotator mistral --run-id mistral-v1-crosscheck \
  --bundle verification/build/crosscheck-input
python3 infrastructure/minerva/submit.py \
  --job-yaml verification/experiments/minerva/annotate/job-l40s.yaml \
  --input-dir verification/build/minerva-annotate-input
```

Both jobs can wait in the queue at the same time. Each has a 3-hour limit.
From the smoke run, expect about 20 minutes of annotating for Qwen. Mistral
on the L40S has not been timed.

## 4. Fetch both runs

When a job has left `ssh minerva 'squeue --me'`, fetch it. For Qwen:

```bash
run='minerva:REMOTE_RUN_DIR'
r=verification/runs/minerva/qwen-v1-crosscheck
mkdir -p $r
scp -r "$run/output" $r/
scp "$run/slurm.log" $r/
```

`REMOTE_RUN_DIR` is the path after `minerva:` in the `Remote run directory:`
line of that job. Do the same for Mistral, with
`r=verification/runs/minerva/mistral-v1-crosscheck` and its own remote run
directory.

## 5. Check each run

Make the checks in
[step 6 of the smoke run](annotators-smoke-run.md#6-check-each-run) for
each run. Also check:

- `output/runs/RUN_ID/summary.json` lists 21 cases;
- no case has status `error`. A `ContextLimitError` names the case and its
  estimate; send it back, and do not change the configs;
- note how many cases have status `invalid_output`, and how many stopped
  at the output limit (these are also in `suspected_truncation_cases`):

  ```bash
  grep -l '"finish_reason": "length"' $r/output/runs/*/cases/*/status.json | wc -l
  ```

If a job stopped at its time limit, `slurm.log` has a line with
`DUE TO TIME LIMIT`. Send the run back as it is; do not rerun it.

## What to send back

Send both run directories as one archive. Do not commit them.

```bash
tar czf annotators-crosscheck.tgz -C verification/runs/minerva \
  qwen-v1-crosscheck mistral-v1-crosscheck
```

With the archive, write down for each run:

1. the run ID and the GPU type;
1. the job ID and the remote run directory;
1. `status_counts` and `suspected_truncation_cases`;
1. `tokens.max_prompt_tokens`, and how many cases ended with
   `finish_reason` `length`;
1. the `latency_s` of each case, and `server_load_s`, `annotate_start`
   and `annotate_end` in `timing.json`;
1. the highest GPU memory used;
1. the commit you ran, and anything that went wrong, with its `slurm.log`.
