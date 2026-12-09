# Cross-check of dataset v1

This directory holds the author's decisions on the cross-check of the v1 L
labels and the summaries that `crosscheck compare` wrote with them. The
annotator runs themselves are not committed.

## Round 1

Round 1 compared Qwen 2.5 14B and Mistral Small 3.2 24B with the labels of
the build at commit `c561c95`
([annotators-crosscheck-run.md](../annotators-crosscheck-run.md)).

- `round-1/summary.json`: agreement, kappa and AC1, and the decisions.
- `round-1/decisions.json`: one decision per case, with its reason and
  evidence. Claude Sonnet drafted them, Claude Opus reviewed them
  independently, and the author decided.

The decisions keep 16 labels and change 5:

- `c-2320a9` and `c-f0f2d4` were I5 (infeasible). Ruling the CVE out
  needs public CVE data that the documents do not state, so the patches are
  now U5 (unsupported).
- `c-c3d5f3` and `c-d88a76` kept a sentence that denied the injected path,
  which made each case also a contradiction. The template and the patch
  now remove it.
- `c-ccbfe3` had its claim in an `unscored_` field, which the annotator
  prompt tells reviewers to skip. The patch moves the claim to a step.

A search of every I and U patch case then found more sentences that deny
the injected step, some in other scenarios. The patches and templates now
remove them, which also changes the TARA of `c-00330a`, `c-2bd80e`,
`c-1bbcdf` and `c-d10789`. Together, 9 cross-check cases have new case
IDs in the next build.

## Round 2

Round 2 runs both annotators again on all 21 cross-check cases of the new
build. Its decisions and summary go in `round-2/`, and the v1 dataset
config names that summary.
