# Improvement phase: to-do list

Open points that belong to a later stop point. Nothing here is implemented.

## I4: list indices in evidence field paths

**Problem.** `review/evidence.py` follows field paths without list indices
(its docstring and ADR 0001 say so). A path such as
`diagnostic_services[0].security_access_required` is reported as "field not
found", although the quote is correct. Models write such paths often:

| Run (v1 dev) | Quote items with an index in the path | Of these, resolved when the index is removed |
|---|---|---|
| Reviewer A, `gemma3-27b-v1-dev-t2` | 43 | 27 |
| Reviewer B, `gemma3-27b-v1-dev-t2b2-r1`, `verdicts.json` | 32 | 26 |

The second row counts every record in the verdict files. It holds the
evidence of A and of B, so an item can occur more than once.

**Effect.** The evidence check feeds the "unsupported findings" metric, is
shown to reviewer B with the finding, and decides `drop_unverified` in B. In
`t2b2-r1` none of the three `drop_unverified` decisions involves such a path,
so no finding of the step 10 main configuration was lost this way. Whether the
failed check that B sees changed any of its verdicts is not known.

**For the I4 design.** Propose a fix as a new version of the lookup with its
own tests; the old behavior stays the default for the step 10 configurations.
To decide there: whether an index selects exactly that element or is only
removed (a wrong index should not resolve), and which spellings count (`[0]`,
`.0`). `evidence.py` is not changed before I4 is approved.

## I4: cost of reviewer B with Qwen3.8-27B

With thinking, one request took about 2 minutes in the probe. The design
estimates the number of B calls and the time, removes equal requests with the
cache across cases, and splits a job that is expected to take more than 100
minutes.

## I4: boundary between infeasible and unsupported

Both Qwen models put c-f5314d under `unsupported`. The checker prompts must
state the boundary:

- The documents state a condition for access and the step violates it:
  `infeasible`.
- The documents do not mention the matter at all: `unsupported`.

## I6: two checker models

Optional, depending on the time: run the checkers with Qwen3.8-27B on the
tune set too and evaluate the combination that keeps a finding only if both
models report it.

## I6: "not specified" values and the overlap rule

On c-a759a0 (U3) the feasibility checker, in prompts v1 and v2, reports a
value that the documents call "not specified" as `infeasible`. The overlap
rule keeps the infeasible finding, so a right `unsupported` finding of the
claim checker would turn into a wrong category. The ablation without the
overlap rule must report these cases separately.
