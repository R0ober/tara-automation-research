# Generation architecture

This page explains how the generation pipeline works and where each piece of
code lives. Read it before your first change.

## The data flow

Every arrow is one job. Every file records the SHA-256 of the files it was
made from, so a result can never be mixed up with another run's inputs.

```
item-definition.json                    written by people, approved in TARAV
   │
   │  inventory job      asset_identification/candidates.py  (calls propose.py once per function)
   ▼
asset-candidates.json                   records input_sha256 (the item)
   │
   │  consolidate job    asset_identification/consolidate.py
   ▼
consolidated-inventory.json             records input_sha256 and candidate_inventory_sha256
   │
   │  scenarios job      threat_scenarios/batch.py  (prepare.py, then asset_pass.py once per asset)
   ▼
scenarios.db                            the run database, also the checkpoint for resuming
threat-scenarios.json                   readable export of scenarios.db
   │
   │  attack_paths job   attack_path/batch.py  (produce.py once per threat scenario)
   ▼
scenarios.db                            the same database, with attack_tree_* tables added
attack-trees.json                       readable export of the trees, with each scenario's Stage 2 context
```

Stage 3 does not get a database of its own. It adds its tables to the
finished Stage 2 `scenarios.db`, so each tree sits next to the scenario,
requirements and damage scenarios it was built from (see
[decision 5](decisions/0005-attack-trees-in-the-stage-2-database.md)).

The launcher on your laptop starts each job on Minerva, waits for it,
downloads the output, and checks it before starting the next job.

## Where things live

```
generation/
├── launcher/                  Runs on your laptop. Standard library only.
│   ├── review_and_submit.py   CLI: review in TARAV, then run all jobs
│   ├── rerun_scenarios.py     CLI: run (or resume) only the scenarios job
│   ├── rerun_attack_paths.py  CLI: run (or resume) only the attack_paths job
│   ├── repeat_runs.py         CLI: repeat runs for evaluation, kept in evaluation/runs/
│   ├── pipeline.py            The order of the jobs
│   ├── jobs.py                What each job produces, and its Slurm options
│   ├── minerva.py             SSH, scp, sbatch, sacct. Knows nothing about TARA.
│   └── checks.py              Checks downloaded results between jobs
├── src/tara_generation/       Runs inside the container on Minerva.
│   ├── asset_identification/  Stage 1 (ISO/SAE 21434 clause 15.3)
│   ├── threat_scenarios/      Stage 2 (clause 15.4)
│   │   └── scenario_store.py  ALL SQL for scenarios.db, Stage 3 tables included
│   ├── attack_path/           Stage 3 (clause 15.6 attack path analysis, 15.7 feasibility)
│   │   ├── tree.py            The tree format and its checks
│   │   ├── produce.py         One agent pass for one threat scenario
│   │   └── batch.py           Every threat scenario, saved one tree at a time
│   ├── item/
│   │   ├── lookup.py          Find elements and links in an item definition
│   │   └── citations.py       The one citation rule
│   ├── llm/
│   │   ├── prompts.py         Every instruction sent to the model
│   │   ├── agent_tools.py     The tools the model can call
│   │   ├── structured.py      Build an agent that must answer in a schema
│   │   └── tracing.py         Logs model decisions and tool calls
│   ├── references/            MITRE ATT&CK and ISO lookups
│   ├── contracts.py           The format of every file passed between jobs
│   ├── config.py              Chat model settings
│   ├── errors.py              Error classes
│   └── files.py               Hashing and atomic JSON writes
├── evaluation/runs/           Repeated runs for the evaluation metrics (kept in git)
├── experiments/demo/pipeline/ job.sh (runs on Minerva) and client.def (the image)
├── scripts/                   Rebuild the reference databases in data/
├── data/                      Reference data (see data/README.md)
├── tarav/                     The item review and validation tool (Go)
└── tests/
```

### Import rules

- **Import our own modules, never names from them.** Every call to our own
  code then says where it comes from:

  ```python
  # Yes
  from tara_generation.llm import agent_tools

  tools = agent_tools.build_item_tools(architecture)

  # No: a reader cannot tell where build_item_tools lives
  from tara_generation.llm.agent_tools import build_item_tools

  tools = build_item_tools(architecture)
  ```

  This applies to `tara_generation`, `generation.launcher` and the test
  `helpers`. Do not name a local variable after an imported module (for
  example `store = ...` when `store` is a module). Standard library and
  third-party imports (`from pathlib import Path`) are unchanged.
- In tests, patch a function on the module that defines it
  (`patch.object(propose, "propose_assets")`), because callers look it up
  there.
- `asset_identification/` and `threat_scenarios/` never import from each
  other. Shared code goes in `item/`, `llm/`, `contracts.py`, `config.py`,
  `errors.py` or `files.py`.
- `attack_path/` imports `threat_scenarios/scenario_store.py`, because Stage 3
  reads and extends the Stage 2 database. Nothing imports `attack_path/`, and
  `scenario_store.py` takes and returns plain dicts, so it does not depend on
  the tree classes.
- `launcher/` never imports `tara_generation`. It runs on your laptop without
  the package's dependencies.
- Only `threat_scenarios/scenario_store.py` runs SQL against `scenarios.db`. The
  launcher has read-only queries in `launcher/checks.py` and
  `launcher/pipeline.py` that mirror it.

## How an agent works

All four agents follow the same pattern (see `llm/structured.py`):

1. Build an agent with tools and an **answer schema**, a Pydantic class. The
   model submits its answer by "calling" a tool named after that class.
2. Run it. The model calls tools (for example `inspect_item_element`) until
   it submits the answer.
3. Our code checks the answer. The model cannot be trusted to follow the
   rules, so every rule is enforced in code.

| Agent | File | Tools | Answer schema | Checked in code |
| --- | --- | --- | --- | --- |
| Propose assets for one function | `asset_identification/propose.py` | item lookup (architecture only) | `FunctionCandidates` | cited records were inspected; cited fields exist |
| Group candidates into assets | `asset_identification/consolidate.py` | none | `Grouping` | every candidate used exactly once |
| Threat scenarios for one asset | `threat_scenarios/asset_pass.py` | item lookup, MITRE lookup | `AssetScenarios` | requirements belong to the asset; cited fields exist; damage scenarios exist |
| Attack tree for one threat scenario | `attack_path/produce.py` | item lookup | `ReviewTree` | one ROOT, every parent exists, no cycles; every leaf has a feasibility rating; components exist; each entry point is an interface its component declares; cited fields exist |

### What the model sees

The model sees prompts (`llm/prompts.py`), tool names and docstrings
(`llm/agent_tools.py`), the answer schemas (class names, field names,
docstrings), the error messages we send back on a retry, and the tool results.

Changing any of these changes agent behaviour. `tests/test_model_surface.py`
records all of it and fails when something changes. That is intended:
evaluate the change on a real run, then regenerate the golden file.

## Rules the code enforces

- **Citations.** Every claim cites an element ID and a JSON Pointer. The
  pointer must be the element's record or an existing field inside it
  (`item/citations.py`). In Stage 1, the model must also have inspected the
  record in the same conversation.
- **Inputs belong together.** Each output stores the SHA-256 of its inputs.
  The launcher and the database check those hashes before using a file.
- **No half-written files.** JSON is written to a temporary file and moved
  into place (`files.write_json_atomically`). The database is built in a
  temporary folder and linked into place when complete.
- **One failure does not stop a run.** A failed function or asset is recorded
  with its error, and the run continues. Stage 2 can resume from its database
  and retry only the unfinished assets. Stage 3 can resume from
  `attack-paths.partial.db` and retry only the threats without a completed tree.

## Glossary

| Term | Meaning |
| --- | --- |
| Item definition | The JSON description of the system under analysis: functions, components, connections, interfaces, and the assets and damage scenarios people already wrote. |
| Function | Something the item does, for example "apply brakes on request". Stage 1 runs once per function. |
| Architecture | The functions, components, connections and interfaces. Stage 1 sees only these. |
| Asset candidate | One asset the model proposes for one function, with one security property. ID: `<function_id>:<n>`. |
| Candidate inventory | `asset-candidates.json`: the candidates of every function. |
| Consolidated asset | A group of candidates that describe the same asset. ID: `<item_id>:asset:<smallest candidate ID>`. |
| Requirement (or "claim") | One candidate copied into its consolidated asset: a function, a security property and evidence. The database calls it a requirement; the Stage 2 prompt calls it a claim. Its ID is the candidate ID (`source_candidate_id`). |
| Damage scenario | Harm written by people in the item, under an asset. Stage 2 links threat scenarios to them. |
| Threat scenario | How a security property of an asset could be lost, described at the functional level. ID: `<asset_id>:scenario:<n>`. |
| Citation / evidence | An element ID plus a JSON Pointer to a field in that element's record. |
| JSON Pointer | A path into a JSON document, for example `/components/3/hosted_software/1`. `~1` stands for `/` and `~0` for `~` inside a key. |
| Attack tree | How a threat scenario could be carried out. A single ROOT (the threat), AND_GATE and OR_GATE nodes for conditions, and LEAF_EXPLOIT nodes for concrete steps. One row per node in `attack_tree_nodes`. |
| Entry point | The interface an attack step goes through: an `interface_id` that the step's component declares in the item. |
| Feasibility rating | How hard a leaf step is to carry out: High, Medium, Low or Very low (ISO/SAE 21434 clause 15.7), with a rationale. |
| Node assumption | A condition a tree node depends on that the item does not confirm, often taken from the scenario's Stage 2 assumptions. |
| Pass | One run of an agent for one function (Stage 1), one asset (Stage 2) or one threat scenario (Stage 3). |
| Attempt | One try at an asset's pass. A resumed run adds a new attempt for each unfinished asset. |
| Checkpoint | A `scenarios.db` from an earlier run, used to resume. |

## Decisions

The reasons behind the main design choices are in [decisions/](decisions/).
