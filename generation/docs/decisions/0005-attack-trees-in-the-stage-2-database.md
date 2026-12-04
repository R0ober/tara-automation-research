# 5. Attack trees are stored in the Stage 2 database

Status: accepted

## Context

Stage 3 builds one attack tree per threat scenario. Each tree depends on its
scenario, the scenario's requirements and evidence, and the damage scenarios it
links to. All of these are already in the Stage 2 `scenarios.db`. Stage 4 (risk
determination) will need each leaf's feasibility next to the damage the scenario
causes.

An earlier version copied the threat scenarios into a separate Stage 3 database
and stored each tree as nested JSON.

## Decision

Stage 3 adds two tables, `attack_tree_passes` and `attack_tree_nodes`, to the
finished Stage 2 `scenarios.db`. The schema is `ATTACK_TREE_SCHEMA` in
`threat_scenarios/scenario_store.py`.

Each node is one row with its own columns: parent, type, component, entry point,
evidence, feasibility rating and rationale. Node assumptions are a JSON list,
like the Stage 2 scenario assumptions. The database also enforces the tree's
basic rules: valid types and ratings, a ROOT has no parent and every other node
has one in the same tree, and every leaf has a rating.

A tree and its pass row are written in one transaction, so a completed threat
always has its whole tree. The job works on a copy of `scenarios.db`. The
launcher replaces the local `scenarios.db` with the result only when every tree
has completed, and otherwise keeps it as `attack-paths.partial.db` to resume from.

## Consequences

- Stage 3 can join a tree to its scenario, requirements and damage links in
  SQL, and Stage 4 can do the same with feasibility ratings.
- Unlike Stage 2, Stage 3 does change the local `scenarios.db` after it
  succeeds. It only adds tables, and the Stage 2 tables are not modified.
- The `attack_tree_*` tables are part of the checkpoint format. A partial
  database made with a different table layout cannot be resumed.
- A failed tree is overwritten when it is retried. Stage 3 does not keep an
  attempt history like `scenario_attempts` yet.
