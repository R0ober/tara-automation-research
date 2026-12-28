# Step 11: plan for the test split (draft)

Date: 2026-12-28. **Draft; nothing here has been run.** The criteria and the rules for
reading the findings are fixed by the author (2026-12-28). Each Minerva job still
needs the approval of the author. The configurations are those of Part 1 of
[test-configs.md](test-configs.md).

## Order

| # | Step | Reads test |
|---|---|---|
| 0 | Open the test split in the code of T3 and freeze the four files again | no |
| 1 | Fix the metrics and the reading of the results (below) | no |
| 2 | Rules on test, local | yes, by program |
| 3 | Wave 1: checkers of T3, reviewer A of T2 | yes, by program |
| 4 | Local: assemble, overlap rule, post-filter, plan B | totals only |
| 5 | Wave 2: B b3 of T3, b2 of T2 | yes, by program |
| 6 | Local: assemble and compose T1, T2, T3 | totals only |
| 7 | Evaluate all three in one go | totals |
| 8 | Declare all configurations closed | - |
| 9 | Read findings of holdout and test (below) | yes |

No metric is computed before step 7. Until step 8 nobody opens a test case,
label or finding.

## Step 0: open the test split (done 2026-12-28, `c27afb7`)

`reviewer_d.py`, `reviewer_b_scoped.py`, `stage_d.py` and `report_d.py` refused
test or read only the `dev` split. The proof and the new hashes are in
[test-configs.md](test-configs.md).

- Test is accepted only with an explicit option. **Each of T1, T2 and T3 can be
  staged on test once** (author, 2026-12-28): staging registers the configuration
  with its run IDs in `test-runs.json`, and the name is then used up. A job that
  fails before any answer is submitted again from the same bundle, by the rules of
  `test-configs.md`.
- `stage_d.py` makes the checks that `stage.py` makes for test: a frozen dataset,
  a clean commit, committed configs.
- `report_d.py` prints totals only for test, until step 8.
- Nothing else changes. Proof before the new freeze: the same request keys on v1
  dev, tune and holdout, and the same findings from the stored answers of v1 dev
  and tune.
- Tests use the fake backend and a copy of dev cases under a path named `test`.

## Runs and time

Each model run happens once. The number of test cases is about 75: the quotas of
ADR 0002 add up to 74. The exact number and the number of requests come from the
planning step and are shown before each wave is submitted.

| Run | Rate measured on v1 dev, tune and holdout | Estimate for test |
|---|---|---|
| T3 checkers | 2.8 to 3.8 distinct requests per case, 25 s each | 210 to 280 requests, 90 to 120 min |
| T3 B b3 | 0.6 to 0.9 distinct requests per case, 94 to 119 s each | 40 to 70 requests, 65 to 140 min |
| T2 A | 30 to 33 s per case | 40 min |
| T2 b2 | 1.8 to 2.0 findings per case, 11 to 12 s each | 25 to 30 min |

These are extrapolations. The test cases touch four other scenarios, so the
number of distinct requests can differ.

| Wave | Jobs | Each |
|---|---|---|
| 1 | T3 checkers in two shards; T2 A | 45 to 60 min; 40 min |
| 2 | T3 B in jobs of at most 30 requests (2 or 3); T2 b2 | up to 60 min; 30 min |

In total about 220 to 330 min of GPU time in 6 or 7 jobs. The jobs of a wave can
run at the same time. Failed jobs follow the rules of `test-configs.md`.

## Metrics

The same as for holdout look 2, for T1, T2 and T3 side by side:

1. TP / FP / FN.
2. L-tier recall, total and by operator, with Wilson 95% intervals.
3. M-tier recall, by operator.
4. False positives per case: the count of the evaluation, and the upper bound
   with all known-issue findings.
5. False positives on correct added steps. **This does not apply:** test has no
   such step and no benign case (ADR 0002). It is reported as "none in the set".
6. Answers that used up the thinking budget (T3), suspected truncations (T2).
7. Model time.

ADR 0002 also asks for precision with and without the clean cases. It is added.

**Criteria for T3**, fixed before any run on test (author, 2026-12-28):

| Criterion | Value on holdout, for comparison |
|---|---|
| L-tier recall at least 40% | 79% |
| At most 0.2 false positives per case (count of the evaluation) | 0.067 |
| M-tier recall not below T1 | equal |

They only decide how the conclusion of the report is worded. If one is missed,
no configuration is changed and nothing is run again. The result on test is the
final result.

## Reading the findings after the test run

This starts only after step 8, when no configuration can change any more. **It
serves the report only. It changes no configuration, prompt, label or metric**, and
the numbers of step 7 stay as they are. Corrected numbers are given next to them,
marked as such.

| Question | What is read | Sets |
|---|---|---|
| Is the reason right? | every L-tier true positive of T2 and T3, against the label evidence | holdout, test |
| How many known-issue findings are real false positives? | every known-issue finding of T2 and T3, against the note of the issue | holdout, test |
| Why was the I4 defect of holdout lost? | the finding of feasibility and the verdict of B on it | holdout |
| Why are U2 defects missed? | the answers of claim on the U2 steps, and B's verdict if there was a finding | holdout, test |
| Which false positives are real? | every false positive of T2 and T3 | holdout, test |

**Blind reading (author, 2026-12-28):**

- **Scope:** all L-tier true positives, all false positives and all known-issue
  findings of T2 and T3. Nothing is sampled.
- Claude prepares a sheet with the finding, the text of the object, the quotes, and
  the label evidence or the note of the known issue. **The sheet does not name the
  configuration, the model or the run, and the order is random.** Claude adds no
  judgment of its own.
- The key from item to configuration is a separate file. Its SHA-256 is recorded
  before the author starts, and it is opened only when all judgments are final.
- The author judges each item: for a true positive "reason right" or "reason
  wrong"; for a false positive or a known-issue finding "real false positive" or
  "not". A known-issue finding is a real false positive if its reason is not that
  issue.
- Equal findings on equal objects are judged once and counted per case.
- Then the key is opened, and recall and false positives per case are given by
  reason, next to the unchanged numbers of step 7.
- The lost I4 and the missed U2 defects are looked at after the key is opened,
  because this needs the source.
- Limit: the style of a claim may show which model wrote it.
- After this, holdout is no longer held out. Any later work needs new data.

## Limits to state in the report

- Test has unseen defects in seen documents (ADR 0002): each v1 dev case holds
  the unchanged text of the test scenarios. The numbers do not show how the
  reviewer works on another system.
- During tuning, false positives on the unchanged text of test scenarios were
  counted and used to select a version of the control prompt. They never were a
  ground for a prompt change. False positives of T3 on this text are therefore not
  an independent test.
- T2 was tuned on v1 dev only, T3 on v1 dev and tune.
- One greedy run per configuration; the variation between runs is not measured.
