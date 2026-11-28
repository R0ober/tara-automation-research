# Run the Generation demos

These examples show how to run a container, serve a model, and call a tool on
Minerva. Start with the [CPU item-reader demo](../../../infrastructure/minerva/README.md#submit-the-bbw-example).
Run the commands below **on your laptop, from the repository root**. Each
submission prints a Slurm job ID and a remote run directory.

## Prepare the GPU image and weights

```bash
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/prepare-assets/job.yaml
```

Wait for this job to finish successfully before starting a GPU experiment.
Use `ssh minerva 'sacct -j JOB_ID --format=JobID,State,ExitCode'` with the
printed job ID. The preparation job stores the pinned llama.cpp CUDA image and
both model files in `~/tara-demo/model-inference/assets` on Minerva. Later
runs reuse them. The inference and tool-call demos request one L4 GPU.
Both Stage 1 demos accept any GPU type in the partition.

## Model inference

```bash
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/model-inference/job.yaml
```

After the job completes, open `output/run.txt` for the prompt, model revision,
and GPU. Open `output/response.txt` for the model's answer to the fixed question.

## Tool call

Build the Python tool image once. Rebuild it after changing the reader or the
tool client.

```bash
(cd generation/experiments/demo && apptainer build tool-call/tool-call.sif tool-call/tool-call.def)
python3 infrastructure/minerva/submit.py \
  --job-yaml generation/experiments/demo/tool-call/job.yaml \
  --input-dir shared/architecture/bbw
```

The CUDA image serves Qwen. The Python image sends the prompt, executes the
requested tool, and sends its result back. The first turn requires a tool call.
Open `output/trace.json` to check the call ID, tool result, and final answer.
For BBW, the answer should contain `AUTO-BBW-01`. Run the same command with
`shared/architecture/ota-adas` to check for `AUTO-OTA-ADAS-01`.

To read a trace from your laptop, replace the example path with the remote
directory printed by the launcher.

```bash
ssh minerva 'cat /path/to/your/run/output/trace.json'
```

## Review an item and run the Stage 1 reader

Build tarav and the demo image on your laptop. Submit the job through the review launcher.

```bash
(cd generation/tarav && go build -o bin/tarav ./cmd/tarav)
(cd generation/experiments/demo && apptainer build reviewed-stage1/reviewed-stage1.sif reviewed-stage1/reviewed-stage1.def)
python3 generation/review_and_submit.py \
  --item shared/architecture/ota-adas/item-definition.json \
  --job-yaml generation/experiments/demo/reviewed-stage1/job.yaml
```

Approve the item in tarav to submit it to Minerva. Reject it to stop.
On Minerva, Qwen calls the Stage 1 item reader and receives the full item.
The demo checks the item ID and one component ID against the approved file.
Open `output/result.json` in the printed run directory to see the input hash,
tool call, model answer, and verification result.
If a model reply fails verification, the file includes the failed reply and the reason.

## Generate one Stage 1 candidate

Build the agent image and review the item on your laptop.

```bash
(cd generation/experiments/demo && apptainer build stage1-baseline/stage1-baseline.sif stage1-baseline/stage1-baseline.def)
python3 generation/review_and_submit.py \
  --item shared/architecture/ota-adas/item-definition.json \
  --job-yaml generation/experiments/demo/stage1-baseline/job.yaml
```

The demo requests the item reader on turn one. On turn two, it requires a
tool call and offers only the scenario save tool. The model supplies the arguments. Each run creates
`output/tara_scenarios.db` and stops after the first successful save.
If the agent ends without saving, Slurm reports a failure. Read the tool
calls and errors in `slurm-JOB_ID.log`.

From the run directory on Minerva, print the candidate for human review.

```bash
python3 -c 'import sqlite3; db = sqlite3.connect("file:output/tara_scenarios.db?mode=ro", uri=True); print(db.execute("SELECT threat_id, asset_id, description, root_cause FROM threat_scenarios").fetchone())'
```

## Compare direct JSON drafts

Run the GPU asset preparation above, then download the 27B weights once (16.6 GB).

```bash
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/direct-json/prepare-27b.yaml
```

After the download job succeeds, build the client and review the item.

```bash
(cd generation/experiments/demo && apptainer build direct-json/direct-json.sif direct-json/direct-json.def)
python3 generation/review_and_submit.py --item shared/architecture/ota-adas/item-definition.json \
  --job-yaml generation/experiments/demo/direct-json/job.yaml
```

One GPU runs both models in sequence. Each model receives a short JSON probe,
then the same prompt, complete item, output schema, and 2,048-token reply limit.
Read `threat-scenarios.json` and `validation.json` in `output/qwen2.5-1.5b/` and
`output/qwen3.8-27b/`. Validation checks the structure and references.
Review the scenario descriptions and assumptions against the item. If a reply
fails validation, inspect `response.json` for the original model output. Slurm
reports failure if either model fails. Each model keeps its own results.
