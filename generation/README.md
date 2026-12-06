# Generation

Generates the first steps of a TARA (ISO/SAE 21434) from an item definition:

1. **Asset identification**: propose assets for each function, then merge them
   into one inventory.
2. **Threat scenario identification**: propose threat scenarios for each asset.
3. **Attack path analysis**: build an attack tree for each threat scenario, with
   a feasibility rating on every attack step.

You review the item in TARAV first. After approval, the jobs run on the
Minerva GPU cluster, and the launcher downloads every result to a local run
folder.

New here? Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). It explains the
data flow, the folders, and the words we use.

## Prepare Minerva

Set up the [Minerva SSH connection](../infrastructure/minerva/README.md).
From the repository root, submit the runtime and model preparation jobs.
Run the pipeline after both jobs complete.

```bash
pip install -r infrastructure/minerva/requirements.txt
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/prepare-assets/job.yaml
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/prepare-assets/prepare-27b.yaml
```

## Run the pipeline

Build TARAV and the client image on your laptop. Rebuild the image whenever
anything in `src/` changes, because Minerva runs the code inside the image.

```bash
(cd generation/tarav && go build -o bin/tarav ./cmd/tarav)
(cd generation/experiments/demo && apptainer build pipeline/client.sif pipeline/client.def)
python3 -m generation.launcher.review_and_submit --item shared/architecture/ota-adas/item-definition.json
```

Run the launcher from the repository root. Keep it running while the jobs
execute. It prints each job ID and download location.

To run Stage 2 again from an existing Stage 1 run folder:

```bash
python3 -m generation.launcher.rerun_scenarios --run-dir <stage1-folder>
```

To retry only the failed or unfinished assets, add
`--resume-from <stage1-folder>/<stage2-folder>/scenarios.db`. Each run writes
to a new `stage2-*` folder. In `threat-scenarios.json`, every asset lists its
attempts and their outcomes.

To run Stage 3 again for an existing Stage 2 folder:

```bash
python3 -m generation.launcher.rerun_attack_paths --stage2-dir <stage1-folder>/<stage2-folder>
```

If a Stage 3 job fails, the launcher keeps its partial database as
`attack-paths.partial.db`. Add `--resume-from <stage2-folder>/attack-paths.partial.db`
to retry only the threats without a completed tree. `scenarios.db` is replaced
only when every tree has completed.

## Repeat runs for evaluation

The evaluation metrics need many runs with the same inputs. `repeat_runs`
saves them in `generation/evaluation/runs/<experiment>/`, which is kept in git
so everyone can see each other's runs.

```bash
# The whole pipeline, 10 times (scenario coverage, vulnerability detection):
python3 -m generation.launcher.repeat_runs full --experiment ota-adas \
    --item shared/architecture/ota-adas/item-definition.json --runs 10

# Only Stage 3, 10 times on one frozen Stage 2 result (consistency, validity,
# hallucination rate). Pass --stage2-dir <stage1-folder>/<stage2-folder> instead
# of --item to reuse an existing Stage 2 result without attack trees.
python3 -m generation.launcher.repeat_runs stage3 --experiment ota-adas \
    --item shared/architecture/ota-adas/item-definition.json --runs 10
```

Run the same command again to add more runs. It refuses if the client image,
job script, model, chat settings or inputs changed, because the runs would no
longer be comparable; use a new `--experiment` name then. Every run folder has
a `status.json` that says whether it completed, which stage failed, and how
many trees finished. See the docstring of `launcher/repeat_runs.py` for the
folder layout.

## Develop and test locally

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e "./generation[dev]"
pytest generation/tests                 # all tests, no GPU or Minerva needed
ruff check generation && ruff format generation
```

`tests/test_model_surface.py` records everything the agents send to the
model. If it fails, your change alters agent behaviour. See the test's
docstring before you regenerate its golden file.

You can run a single step locally against any OpenAI-compatible server:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8080/v1 OPENAI_MODEL=<model>
python -m tara_generation.asset_identification.propose --item <item.json> --function-id FUNC-01
```
