# Evaluation runs

The evaluation metrics compare many runs of the generation pipeline with the
same inputs. This folder keeps those runs in git, so everyone can see and
measure each other's runs.

## Which runs feed which metric

| Mode | What runs | Metrics |
| --- | --- | --- |
| `stage3` | Only Stage 3 (attack trees), on one frozen Stage 2 result. Every run sees the same threat scenarios. | Consistency, attack-path validity, topological and physical validity (hallucination rate) |
| `full` | The whole pipeline from the item definition. | Known-scenario coverage, known vulnerability detection rate |

## Before you start

1. Set up Minerva and prepare the model once (see [../README.md](../README.md)).
2. Build TARAV: `(cd generation/tarav && go build -o bin/tarav ./cmd/tarav)`.
3. Build the client image whenever anything in `src/` changed since the last
   build. The script refuses an image older than the code.

   ```bash
   (cd generation/experiments/demo && apptainer build --force pipeline/client.sif pipeline/client.def)
   ```

Run every command from the repository root, and keep the terminal open while
the jobs run. Each Stage 2 or Stage 3 job can take up to 4 hours.

## Stage 3 runs

The first time, give the script a frozen Stage 2 result. Either reuse an
existing one that has no attack trees yet:

```bash
python3 -m generation.launcher.repeat_runs stage3 --experiment ota-adas \
    --stage2-dir tmp/minerva/stage1-8qu1ibvz/stage2-j1sgirme --runs 10
```

or let the script run Stage 1 and 2 once to make it (TARAV opens for approval):

```bash
python3 -m generation.launcher.repeat_runs stage3 --experiment ota-adas \
    --item shared/architecture/ota-adas/item-definition.json --runs 10
```

The result is copied to `stage3/base/`. A Stage 2 folder whose Stage 3
already completed can't be used, because its database holds the trees and
Stage 3 would skip those threats.

To add runs later, leave out `--stage2-dir` and `--item`:

```bash
python3 -m generation.launcher.repeat_runs stage3 --experiment ota-adas --runs 5
```

## Full pipeline runs

```bash
python3 -m generation.launcher.repeat_runs full --experiment ota-adas \
    --item shared/architecture/ota-adas/item-definition.json --runs 10
```

TARAV opens once. The approved item is used for every run.

## Options

| Option | Meaning |
| --- | --- |
| `--runs N` | How many new runs to add (default 10). |
| `--parallel N` | How many runs are in flight at once (default 3). Slurm may still queue them. |
| `--verbose` | Show every file transfer. |

## What you get

```
generation/evaluation/runs/<experiment>/
├── full-pipeline/
│   ├── manifest.json
│   └── run-01/   item-definition.json, asset-candidates.json, consolidated-inventory.json,
│                 scenarios.db, threat-scenarios.json, attack-trees.json, status.json
└── stage3/
    ├── manifest.json
    ├── base/     the frozen Stage 1 and 2 result
    └── run-01/   scenarios.db (base plus this run's trees), attack-trees.json, status.json
```

- `manifest.json` records what produced the runs: the client image and job
  script hashes, the model weights, the chat settings (temperature), the input
  hashes and the git commit.
- `status.json` says whether the run `completed` or `failed`, which `step`
  failed, the error, and how many trees completed out of how many threats.
- A failed run is kept. The trees it finished are in its `scenarios.db` and
  `attack-trees.json`, and they count as results. Decide per metric whether to
  include them.

At the end the script prints a summary table, then the `git add` command for
the experiment folder.

## When the script refuses

- **"holds runs made with a different …"**: the image, job script, model,
  chat settings or inputs changed since the first run of this experiment. The
  new runs would not be comparable. Use a new `--experiment` name.
- **"client.sif is older than …"**: rebuild the image (see above).
- **"already has attack trees"**: use a Stage 2 folder from before Stage 3,
  or pass `--item` to make a new base.

## If you stop it

Ctrl+C stops the local script. Jobs already submitted keep running on
Minerva, and their runs are marked `failed` locally. Cancel them on Minerva
with `scancel <job id>` if you don't need them. Start the command again to
add new runs; the failed folders stay as they are.

## Sharing

```bash
git add generation/evaluation/runs/<experiment>
git commit -m "eval: add <experiment> runs"
```

Each run is about 0.5 MB.

## Metrics

`metrics.py` measures the two metrics that need no judge. Each check writes
one CSV to `generation/evaluation/results/`, covering every experiment (folder
of `run-NN`) under `--runs-root`:

```bash
python3 -m generation.evaluation.metrics consistency   # results/consistency.csv
python3 -m generation.evaluation.metrics hallucination # results/hallucination.csv
python3 -m generation.evaluation.metrics all --runs-root generation/evaluation/runs/bbw
```

Only completed trees count. Each tree is expanded into its attack paths: an
OR_GATE gives alternatives, an AND_GATE joins its children in `sequence_order`.
A path is its ordered list of leaf `(component_id, entry_point)` steps.

- **consistency.csv**: one row per threat per pair of runs.
  - `path_jaccard` compares whole paths.
  - `step_jaccard` compares the set of steps only.
- **hallucination.csv**: one row per tree.
  - `invalid_transitions` counts consecutive steps between two components
    that share no interface or connection in the item definition.
  - `invalid_transitions_strict` also counts a move where the second step's
    entry point isn't an interface the two components share.
  - `unknown_components` and `undeclared_entry_points` stay at 0, because
    Stage 3 already rejects those.

`metrics.ipynb` recomputes both CSVs and plots them with seaborn. It needs
pandas, seaborn and Jupyter:

```bash
pip install -e "./generation[analysis]"    # or, without touching a venv:
(cd generation/evaluation && uv run --no-project --with jupyter --with pandas --with seaborn jupyter lab metrics.ipynb)
```
