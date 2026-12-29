# Step 11: results on the test split

Evaluated once, on 2026-12-29, after all runs of T1, T2 and T3 were complete
([plan](2026-12-28-step11-test-plan.md), [configurations](test-configs.md),
[ledger](test-runs.json)). These numbers are final. No case, label, finding or
answer was opened for them. The [blind reading](2026-12-29-step11-blind-reading.md),
judged by the author with the help of Claude, came later. By reason, T3 has an
L recall of 9/15 = 0.60 [0.36, 0.80] and no false positive on test; T2 has 0/15 and
0.392 false positives per case.

## Runs

74 cases, two of them clean. 425 requests in 6 jobs, all on uranus. No answer is missing
or invalid, there was no retry, and no job was submitted twice.

| Run | Jobs | Requests | Budget used up | Model time |
|---|---|---|---|---|
| T3 feasibility | 335348, 335349 | 45 | 21 | 21 min |
| T3 claim | same | 45 | 0 | 22 min |
| T3 rationale | same | 13 | 0 | 3 min |
| T3 control | same | 75 | 3 | 37 min |
| T3 B b3 | 335368, 335369 | 46 | 26 | 93 min |
| T2 A | 335350 | 74 | - | 40 min |
| T2 b2 | 335370 | 127 | - | 25 min |

Model time: T3 176 min, T2 65 min. T1 has no model.

## Results

Brackets are Wilson 95% intervals.

| | T1 rules | T2 Gemma | T3 full |
|---|---|---|---|
| **TP / FP / FN** | 73 / 0 / 15 | 73 / 30 / 15 | **83 / 0 / 5** |
| **L recall** | 0/15 [0.00, 0.20] | 0/15 [0.00, 0.20] | **10/15 = 0.67 [0.42, 0.85]** |
| C7 | 0/2 | 0/2 | 2/2 [0.34, 1.00] |
| C8 | 0/1 | 0/1 | 1/1 [0.21, 1.00] |
| I2 | 0/2 | 0/2 | 2/2 [0.34, 1.00] |
| I3 | 0/1 | 0/1 | 1/1 [0.21, 1.00] |
| I4 | 0/1 | 0/1 | 1/1 [0.21, 1.00] |
| U2 | 0/1 | 0/1 | 0/1 [0.00, 0.79] |
| U3 | 0/1 | 0/1 | 1/1 [0.21, 1.00] |
| U4 | 0/1 | 0/1 | 0/1 [0.00, 0.79] |
| U5 | 0/5 | 0/5 | 2/5 [0.12, 0.77] |
| **M recall** | 73/73 [0.95, 1.00] | 73/73 | 73/73 |
| **FP per case** | 0 | 0.405 | **0** |
| Known-issue findings | 0 | 39 | 35 |
| **FP per case, upper bound** | 0 | 0.932 | 0.473 |
| **Precision** | 1.000 | 0.709 | 1.000 |
| Precision without clean cases | 1.000 | 0.716 | 1.000 |

For 0 of n the upper limit of the interval is 0.66 (n = 2), 0.79 (n = 1) and 0.43
(n = 5).

## Criteria for T3

| Criterion | Result | Reached |
|---|---|---|
| L recall at least 40% | 67% [42%, 85%] | yes |
| At most 0.2 false positives per case (count of the evaluation) | 0 | yes |
| M recall not below T1 | 73/73 and 73/73 | yes |

## T3 on holdout and test

| | holdout (30 cases) | test (74 cases) |
|---|---|---|
| TP / FP / FN | 19 / 2 / 4 | 83 / 0 / 5 |
| L recall | 15/19 = 0.79 [0.57, 0.91] | 10/15 = 0.67 [0.42, 0.85] |
| C7, C8 | -, 4/4 | 2/2, 1/1 |
| I2, I3, I4 | -, -, 6/7 | 2/2, 1/1, 1/1 |
| U2, U3, U4, U5 | 0/2, 4/4, -, 1/2 | 0/1, 1/1, 0/1, 2/5 |
| M recall | 4/4 | 73/73 |
| FP per case | 0.067 | 0 |
| FP per case, upper bound | 0.767 | 0.473 |
| Precision | 0.905 | 1.000 |

The holdout numbers are those of look 2.

## Notes

- **Budget of feasibility.** On test 21 of 45 requests (47%) used up the thinking
  budget of 4096, against 28% on tune, 25% on holdout and 44% on v1 dev. The recall of the
  infeasible defects is 4/4 on test all the same (I2 2/2, I3 1/1, I4 1/1). With 4
  defects this does not show that the budget has no effect.
- **Budget of B b3.** 26 of 46 requests (57%) used it up, against 50% on v1 dev, 16% on
  tune and 35% on holdout. All answers were valid.
- **All 5 missed defects are of the category unsupported** (U2, U4, and three U5).
  On holdout 3 of the 4 missed defects are (two U2, one U5).
- An L-tier true positive means the right category and place. The reasons, the
  false positives and the known-issue findings are read in the blind reading.
- The upper bound counts every known-issue finding as a false positive.
- 15 L-tier defects: one is about 7 percentage points.
