# 2. A SQLite run database for Stage 2

Status: accepted

## Context

Stage 2 runs for hours on a shared cluster. Jobs hit time limits or fail
part-way. We need to keep finished assets, retry only the others, and keep a
history of what was tried.

## Decision

Each Stage 2 run has its own SQLite database, `scenarios.db`. It holds a copy of
the inputs (identified by SHA-256) and the results. An asset's pass and its
scenarios are written in one transaction, so a completed asset always has all
of its scenarios. Every attempt is recorded in `scenario_attempts`.

To resume, the launcher uploads a copy of an earlier `scenarios.db`. The new
run continues from it and writes to a new folder, so the earlier run is never
changed.

All SQL lives in `threat_scenarios/scenario_store.py`.

## Consequences

- Resuming needs no extra bookkeeping files.
- The table layout is part of the checkpoint format. Changing a table means
  older checkpoints can no longer resume unless `ScenarioStore.start_new_run`
  upgrades them. It already does this for the history tables.
- `threat-scenarios.json` is an export for people. The database is the source
  of truth.
