# Runs t2b2-r1, rulesb2-r1 and rulesb1-r1 (reviewer B, dataset v1, dev)

Date: 2026-12-26. Step 10, first dev runs of prompt b2
([change record](2026-12-26-reviewer-b-prompt-v2.md)), with b1 as the control
on the rules run ([b1 runs](2026-12-26-gemma3-27b-v1-dev-b1-runs.md)).

## Result in short

- On t2-f13a, b2 keeps c-f5314d and removes 30 of 50 FPs. b1 removed all 50
  FPs and both TPs. Of the 20 FPs left, 16 are P1.
- H1 with b2 is 40 / 20 / 8, against 40 / 47 / 8 without B and 39 / 0 / 9 for
  the rules alone.
- On the 39 real M-tier defects of the rules run, b2 keeps 25 and b1 keeps
  22. The gain is all in `unsupported` (8 against 0 of 12), where only b2's
  definition names the defect kinds. On the 27 contradiction and infeasible
  findings b2 keeps fewer: 17 against 22.
- That loss comes from one kind of finding, a reference field that holds
  several IDs or extra text: b1 keeps 6 of 8, b2 none.

## Runs

| Item | t2b2-r1 | rulesb2-r1 | rulesb1-r1 |
|---|---|---|---|
| Run ID | `gemma3-27b-v1-dev-t2b2-r1` | `gemma3-27b-v1-dev-rulesb2-r1` | `gemma3-27b-v1-dev-rulesb1-r1` |
| Source run | `gemma3-27b-v1-dev-t2-f13a` | `rules-v1-dev` | `rules-v1-dev` |
| Prompt | b2 | b2 | b1 |
| Minerva job (L40S, uranus) | 332172 | 332173 | 332174 |
| Job time | 17 min 43 s | 11 min 54 s | 9 min 47 s |
| Findings checked | 81 | 39 | 39 |
| Latency per finding, mean / max | 11.8 / 18.2 s | 15.6 / 28.5 s | 12.3 / 25.6 s |
| Largest prompt / completion (tokens) | 23,783 / 410 | 23,792 / 679 | 23,506 / 582 |

All runs:
- Code `f0aad5d` (not dirty); model config `minerva-gemma3-27b-b.json`,
  SHA-256 `ce639446…`; dataset manifest `b3f5e8d2…`.
- Prompt SHA-256: b2
  `6e658ece9ae6b57f2a614d036206394fc9e3cc875d4b71500054bd288791dea4`, b1
  `0359e045c7bdcee24e9abf70541bfc7013f6689ac6c640d36e2e820a6b0376bb`.
- All 43 cases are `ok`: one call per finding, no retry, no suspected
  truncation.
- The fetched files have the same hashes as the remote ones. Output:
  `verification/runs/minerva/<run_id>/` (not in git).

## t2b2-r1: b2 on the findings of reviewer A

| Run | TP / FP / FN | Precision (95% CI) | Recall (95% CI) | M recall | L recall |
|---|---|---|---|---|---|
| t2-f13a (input) | 2 / 50 / 46 | 0.038 [0.011, 0.130] | 0.042 [0.012, 0.140] | 1/39 | 1/9 |
| t2b1-r1 | 0 / 0 / 48 | undefined | 0.000 [0.000, 0.074] | 0/39 | 0/9 |
| t2b2-r1 | 2 / 20 / 46 | 0.091 [0.025, 0.278] | 0.042 [0.012, 0.140] | 1/39 | 1/9 |

- The other views of t2b2-r1: field_level 1 / 21 / 47, differential
  1 / 4 / 47.
- 2 FPs fall on the clean or benign cases (input: 4).

| Decision | t2b1-r1 | t2b2-r1 |
|---|---|---|
| keep | 29 | 51 (2 TP, 20 FP, 29 known issues) |
| recategorize | 0 | 0 |
| drop | 52 | 27 |
| drop_unverified | 0 | 3 |
| b_invalid | 0 | 0 |
| b_error | 0 | 0 |

FPs removed by pattern (`drop` + `drop_unverified`):

| Pattern | FP in | b1 removed | b2 removed | b2 left |
|---|---|---|---|---|
| P1 (+P1b) | 31 | 31 | 15 | 16 |
| P2, P3, P8 | 0 | – | – | – |
| P4 | 3 | 3 | 3 | 0 |
| P5 + P6 | 11 | 11 | 10 | 1 |
| P7 | 5 | 5 | 2 | 3 |
| Total | 50 | 50 | 30 | 20 |

Reading:
- c-f5314d is kept for the right reason: B states that the OBD-II route does
  not meet the access requirement of the item definition.
- c-4ca6e2, the other TP, is a coincidence. B's analysis ends with "the
  attack step is feasible, not infeasible", and its decision is `keep`.
- On the 16 P1 FPs left, B reads "physical access is required" and "the debug
  header is unlocked" as a mismatch between the TARA and the documents. This
  is the misreading of A. The wider definition of `infeasible` (change 5) may
  have opened the way for it; this was not tested on its own.
- The decision still does not always follow the analysis (c-4ca6e2 and
  c-7ac88a here, c-af743f and c-61eb0a in rulesb2-r1), even with the analysis
  first.

## rulesb1-r1 and rulesb2-r1: real defects kept

All 39 findings are TPs, so every `drop` or `drop_unverified` is a mistake.
Intervals are 95 % Wilson. Neither run has a `recategorize`, `b_invalid` or
`b_error`.

| Findings | n | b1 kept | b2 kept |
|---|---|---|---|
| contradiction | 23 | 18 [0.581, 0.903] | 13 [0.368, 0.744] |
| infeasible | 4 | 4 [0.510, 1.000] | 4 [0.510, 1.000] |
| **contradiction + infeasible** | **27** | **22 [0.633, 0.918]** | **17 [0.442, 0.785]** |
| unsupported | 12 | 0 [0.000, 0.242] | 8 [0.391, 0.862] |
| all | 39 | 22 [0.410, 0.707] | 25 [0.484, 0.773] |

The wrong-drop rate is 17/39 for b1 (15 `drop`, 2 `drop_unverified`) and
14/39 for b2 (11 and 3). On the 27 findings it is 5/27 for b1 (3 and 2) and
10/27 for b2 (8 and 2). There, 7 findings are kept only by b1 and 2 only by
b2; an exact McNemar test gives p = 0.18, so the difference is not
established on this sample.

By kind of defect (split made after seeing the results):

| Kind | n | b1 kept | b2 kept |
|---|---|---|---|
| Reference field with several IDs or extra text | 8 | 6 | 0 |
| Other contradiction and infeasible | 19 | 16 | 17 |
| Rating or scored step without a rationale | 7 | 0 | 4 |
| Residual value before the assessment | 5 | 0 | 4 |

### Reasons for the lost findings

b1:
- 7 without a rationale: mostly "the documents do not require a
  justification"; on c-039198 it quotes a scoring basis that the finding says
  is missing.
- 5 residual values: "the TARA does not prohibit stating a target value".
- 3 contradictions: the field format is not specified (c-3f6f05); it says
  that the TARA does not define CG-BRK-04 (c-b311f3); it calls the rule on
  the critical path a guideline (c-eeea9d).
- 2 `drop_unverified` (c-3f6f05, c-61eb0a): B decided `keep`, but one of its
  quotes, a JSON fragment, does not occur in the document as quoted.

b2:
- 7 fields with several IDs (c-2e880a, c-3f6f05, c-61eb0a, c-9f43ef,
  c-af743f twice, c-dc5510): "both components are involved, so listing both
  is accurate". No document states that such a field holds one ID, and
  neither B prompt says so. The checklist of A v2 does.
- 1 summary row (c-25b10f): B finds that the score 15 means Low, and then
  accepts the row that says Medium.
- 2 without a rationale: it takes `technical_detail` for the scoring basis
  (c-039198); it concludes "the assertion is unsupported" and still drops
  (c-af743f).
- 1 residual value (c-027220): the value is a goal, not a current state.
- 3 `drop_unverified` (c-61eb0a, c-df9ff6, c-eeea9d): B decided `keep`. The
  failing quotes are an inexact quote, an empty string for an empty field,
  and a JSON list.

### Limits

- The findings are M-tier, precisely worded, and every quote of the rules
  resolves. Findings of A are harder to judge. The numbers do not transfer to
  the L tier.
- b2 was written after reading B's reasons on dev, so its dev results are
  optimistic.
- The unsupported row compares two definitions, not two biases.
- In H1 the rules never pass through B. These losses do not reduce H1's
  recall; they measure how far B's `drop` can be trusted.

## Hybrid H1 with b2 (rules + t2b2-r1 → F2)

Run: `verification/runs/hybrid/gemma3-27b-v1-dev-t2b2-r1-h1` (not in git). F2
dropped nothing, and no finding was a duplicate of a rule finding.

| Configuration | TP / FP / FN | Precision (95% CI) | Recall (95% CI) | M recall | L recall | FP on clean/benign |
|---|---|---|---|---|---|---|
| Rules alone | 39 / 0 / 9 | 1.000 [0.910, 1.000] | 0.812 [0.681, 0.898] | 39/39 | 0/9 | 0 |
| H1 without B (t2) | 40 / 47 / 8 | 0.460 [0.359, 0.564] | 0.833 [0.704, 0.913] | 39/39 | 1/9 | 3 |
| H1 with b1 (t2b1-r1) | 39 / 0 / 9 | 1.000 [0.910, 1.000] | 0.812 [0.681, 0.898] | 39/39 | 0/9 | 0 |
| H1 with b2 (t2b2-r1) | 40 / 20 / 8 | 0.667 [0.541, 0.773] | 0.833 [0.704, 0.913] | 39/39 | 1/9 | 2 |

- Against the ablation, b2 removes 27 of 47 FPs and keeps the L-tier TP.
- Against the rules alone, the LLM side adds one L-tier TP (c-f5314d) at the
  cost of 20 FPs. One defect is all the evidence for the gain, and it is one
  of the cases that b2 was revised on.
- The other views of H1 with b2: field_level 40 / 21 / 8, differential
  40 / 4 / 8. The differential view treats 16 of the 20 FPs as findings that
  also occur on the clean case.
