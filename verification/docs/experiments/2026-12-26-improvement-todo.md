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
