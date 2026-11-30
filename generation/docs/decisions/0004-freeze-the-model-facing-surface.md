# 4. Freeze the model-facing surface in a test

Status: accepted

## Context

Agent quality depends only on what the model receives: prompts, tool names
and descriptions, answer schemas, tool results and retry messages. Much of that
comes from ordinary-looking code, such as a docstring or a Pydantic field name.
A refactor can change it without anyone noticing, and model output is too
random to compare runs directly.

## Decision

`tests/test_model_surface.py` runs every agent with a scripted fake model and
records each request the model would receive, the chat model settings, and the
files each job writes. It compares them with `tests/golden/model_surface.json`.

## Consequences

- Refactors can be shown to leave agent behaviour unchanged.
- A deliberate prompt or schema change fails the test. Evaluate the change on
  a real run, then regenerate the golden file with `UPDATE_GOLDEN=1` in the
  same commit.
