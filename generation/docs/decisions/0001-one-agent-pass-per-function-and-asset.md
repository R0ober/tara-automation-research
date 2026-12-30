# 1. One agent pass per function, and per asset

Status: accepted

## Context

A local 27B model with a 32k–64k token context runs the agents. A whole item
definition, with every tool result, does not fit in one conversation, and one
bad answer would lose the whole run.

## Decision

Stage 1 runs one independent pass per item function. Stage 2 runs one pass per
consolidated asset. After each pass, the result is saved before the next pass
starts. A failed pass is recorded with its error, and the run continues.

## Consequences

- Each conversation stays small and focused on one function or asset.
- A failure costs one pass, not the run. Stage 2 can retry only what failed
  (see decision 2).
- The same asset is often proposed by several functions, so a separate
  consolidation step has to merge them.
