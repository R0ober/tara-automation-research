# Reviewer B b3 and the overlap rule

Input: the final checker runs `d-feas3-*-r1`, `d-claim2-*-b8192-r1`,
`d-rat1-*-r1` and `d-ctl1-*-r1` on v1 dev (43 cases) and tune (41 cases),
combined with `review/llm/combine.py`. The holdout set is not used here.

## Overlap rule: the three local treatments

Two findings overlap if one is infeasible, the other unsupported, and both name
the same object and field. There are 5 such pairs on v1 dev and 7 on tune, all
between feasibility and claim, all on a step with an infeasible defect. The
fourth treatment (both go to B, which may recategorize) needs the run of B.

Chain without B: rules + (checkers -> F1 + F3a -> F2). F1, F3a and F2 drop
nothing; the duplicate key removes 2 to 4 findings on v1 dev and none on tune.

| Set | Kept | TP/FP/FN | M | L | FP per case | class a | class c |
| --- | --- | --- | --- | --- | --- | --- | --- |
| v1 dev | infeasible | 48/11/0 | 39/39 | 9/9 | 0.256 | 8 | 3 |
| v1 dev | unsupported | 45/16/3 | 39/39 | 6/9 | 0.372 | 8 | 8 |
| v1 dev | both | 48/16/0 | 39/39 | 9/9 | 0.372 | 8 | 8 |
| tune | infeasible | 33/8/1 | 4/4 | 29/30 | 0.195 | 8 | 0 |
| tune | unsupported | 26/15/8 | 4/4 | 22/30 | 0.366 | 8 | 7 |
| tune | both | 33/15/1 | 4/4 | 29/30 | 0.366 | 8 | 7 |

- Class a is a finding on a baseline object, class c a finding with the wrong
  category on an object with a defect. Known-issue findings (66 and 56) are
  not in this table.
- Keeping the infeasible finding is best on both sets: it removes all 12
  overlaps, and each removed finding is a false positive.
- Keeping the unsupported finding loses the infeasible defect of all 12 pairs.
  On v1 dev, two of them are I1 defects, which the rules still find.
- c-a759a0 (U3) is found under every treatment. Feasibility v3 no longer
  reports it, so there is no pair. This also means that the case for which the
  rule was doubted does not test the rule any more.
- The only missed L defect is c-93f4fc (U2, tune).
- The prompts were tuned on these two sets. The recall is therefore biased
  upwards.

## Reviewer B: prompt b3

Grounds for the changes against b2:

- **Input:** B gets an excerpt of the TARA, not the whole of it.
- **Boundary infeasible / unsupported:** section 3 of the design; c-f5314d and
  c-4e135d (v1 dev), c-b50e22 (tune).
- **Two "not a defect" rules**, on assumptions and on open evidence: section 6
  of the design, from the checker prompts.
- **Not in the design:** the definition of a contradiction by a requirement, and
  the "not a defect" rule on requirements. Both follow control v1. Without the
  definition, b2 gives B no reason to keep a C8 defect such as c-57baa8 (v1
  dev). Without the rule, B would judge requirements by another standard than
  the checker.

## Reviewer B: input and calls

A request holds both documents in full, the object and the TARA context that
the checker saw, and one finding with the result of its evidence check. The
rest of the TARA is not shown, so equal findings on equal objects share a
request across cases.

B is planned on the findings with both sides of each overlap. The answers then
serve all four treatments without another model call.

| Run | Findings | Distinct requests |
| --- | --- | --- |
| d-b3-v1dev-r1 | 96 | 29 |
| d-b3-tune-r1 | 100 | 45 |

At 125 s per call this is 154 min, so it is split into three jobs of 25, 25 and 24
calls (about 52 min each, at most about 81).
