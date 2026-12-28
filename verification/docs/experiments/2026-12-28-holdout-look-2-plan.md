# Holdout look 2: plan

Date: 2026-12-28. Approved by the author on 2026-12-28, with the code changes and
the second run of feasibility. The metrics, the criteria and the rules after the
look are fixed before anything is run.

## Metrics, fixed before the look (author, 2026-12-28)

For the full configuration and for the step 10 baseline, side by side on the
same holdout set (30 cases, 19 L-tier defects, 4 M-tier defects, 5 correct
added steps, 2 clean cases):

1. L-tier recall, total and by operator, with Wilson 95% intervals.
2. M-tier recall.
3. False positives per case: the count of the evaluation, and an upper bound
   that adds all known-issue findings. Reasons are not read on holdout, so a
   known-issue finding with a wrong reason cannot be told apart.
4. False positives on the 5 correct added steps.
5. Answers that used up the thinking budget. Gemma has no thinking; for the
   baseline, suspected truncations are given instead.
6. Time.

Only totals are read. No case, label, finding or answer is opened.

## Criteria, fixed before the look (author, 2026-12-28)

For the full configuration on holdout:

| Criterion | Reached if |
|---|---|
| L-tier recall | at least 8 of 19 (40%) |
| False positives, count of the evaluation | at most 6 (0.2 per case) |
| Correct added steps reported | at most 1 of 5 |
| M-tier recall | not below the rule reviewer alone |

The rule reviewer is run on holdout locally for the last row.

## Rules after the look, fixed before the look (author, 2026-12-28)

- After look 2 the configuration is in principle not changed.
- If it is changed, the grounds come from v1 dev or tune only, and look 3 must
  test the change.
- If it is not changed, look 3 is not used and the work goes on to I7.

The bar of the design (section 8) still applies: if more than 1 of the 5 correct
added steps is reported, stop and report.

## Runs

**(a) Full configuration on holdout**

| Run | Requests | Expected time |
|---|---|---|
| feasibility v3, 4096 | 32 (known from look 1) | 13 min |
| claim v2, 8192 | about 32 | 15 min |
| rationale v1, 8192 | at most about 16 | 3 min |
| control v1, 8192 | at most about 51 | 24 min |
| B b3 | about 25 to 35 | 45 to 62 min |

- The numbers of claim, rationale and control are estimates from tune (39, 16
  and 51 requests in 41 cases). No script was run on holdout for them. The plan
  step prints the exact numbers before the job is submitted.
- The number for B is known only after the checkers.
- feasibility is asked again under look 2, with the same prompt and config.
  This keeps all checkers under one look. The checker alone gave 7/4/16 at look
  1; the new run should repeat this, because decoding is greedy. If it does
  not, the difference is reported.

**(b) Step 10 baseline (Gemma: A v1 -> F1 + F3a -> b2, then H1)**

| Run | Basis: v1 dev | tune (41 cases) | holdout (30 cases) |
|---|---|---|---|
| A v1 | 33 s per case | 23 min | 17 min |
| B b2 | 81 findings in 43 cases, 11.8 s each | about 15 min | about 11 min |

The tune run is not a look. The holdout run belongs to look 2. A and B run once
each, with the frozen prompts, configs and modules of `test-configs.md`.

## Jobs

| Wave | Job | Expected |
|---|---|---|
| 1 | Checkers on holdout | about 55 min |
| 1 | A on tune | about 25 min |
| 1 | A on holdout | about 19 min |
| 2 | B b3 on holdout: one job up to 30 requests, else two | 45 to 62 min in total |
| 2 | b2 on tune | about 17 min |
| 2 | b2 on holdout | about 13 min |

Between the waves only local steps run: assemble, combine, post-filter, plan.
They print totals such as the number of findings. The jobs of one wave can run
at the same time. The commands of each wave are shown before it is submitted.

## Evaluation

Both systems are evaluated on holdout only after all jobs are complete, in one
go, with `report_d.py --holdout-look 2`. `python -m tara_verification.evaluation`
is not run on holdout, because its report lists every case. The baseline on
tune may be evaluated in full before that.

## Code changes needed first

No module of the frozen step 10 configuration changes.

1. **Ledger.** `plan_run` accepts a look number once, but look 2 needs two or
   more checker runs, because feasibility has another budget. One call of
   `stage_d.py` shall register one look for all its runs, as one entry with all
   run IDs. The number still works once. The entry also names the Gemma runs,
   because `stage.py` has no holdout check of its own.
2. **`report_d.py`.** Add the Wilson intervals, the sums for L and M, the upper
   bound with known-issue findings, and the budget stops and times of the model
   runs behind a hybrid run. All of these are totals.
3. Tests for both, with the fake backend.

## What the look can and cannot show

- 19 L-tier defects: one defect is about 5 percentage points. The target of 40%
  needs 8 of 19; the target of 0.2 false positives per case allows 6.
- Holdout has no C7, I2 or I3. rationale is not tested on defects.
- Holdout shares its baseline objects with tune and v1 dev, so false positives
  on them are not an independent test. The independent parts are the 19
  defects and the 5 correct added steps.
- CSR-BRK-02.1 is expected as a known-issue finding in every brake case. The
  upper bound of metric 3 will therefore be high (v1 dev 0.77, tune 0.68) without
  any new false positive.
- A match counts as a true positive even if its reason is wrong, because
  reasons are not read.
- Claude drafted the holdout patches (see the dev-ext plan).
- **Exposure while planning (2026-12-28):** when Claude looked up the composition
  table in the dev-ext plan, the output also showed the short overview of the
  themes of the holdout patches. No patch, case or label was opened. The
  configuration was already fixed, and these themes are not a ground for any
  change.
