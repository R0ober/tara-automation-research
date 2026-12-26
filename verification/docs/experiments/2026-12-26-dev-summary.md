# Dev summary of step 10 (dataset v1, dev)

Date: 2026-12-26. All reviewer configurations on the 43 dev cases with 48
defects (39 M-tier, 9 L-tier). The numbers are the main view of the
evaluation (ADR 0001). The decisions that follow from them are in
[ADR 0004](../decisions/0004-reviewer-b-and-hybrid.md), and the frozen
configurations in [test-configs.md](test-configs.md).

F = post-filters F1 + F3a. b1, b2 = reviewer B with prompt v1, v2. "H1
ablation" = H1 without B.

## Configurations

| Configuration | Run ID | TP / FP / FN | Precision (95% CI) | Recall (95% CI) | M recall | L recall | FP on clean/benign | Model time |
|---|---|---|---|---|---|---|---|---|
| Rules | `rules-v1-dev` | 39 / 0 / 9 | 1.000 [0.910, 1.000] | 0.812 [0.681, 0.898] | 39/39 | 0/9 | 0 | none |
| A v1 | `…-t2` | 3 / 96 / 45 | 0.030 [0.010, 0.085] | 0.062 [0.021, 0.168] | 2/39 | 1/9 | 6 | 23 min 41 s |
| A v1 + F | `…-t2-f13a` | 2 / 50 / 46 | 0.038 [0.011, 0.130] | 0.042 [0.012, 0.140] | 1/39 | 1/9 | 4 | 23 min 41 s |
| A v1 + F + b1 | `…-t2b1-r1` | 0 / 0 / 48 | undefined | 0.000 [0.000, 0.074] | 0/39 | 0/9 | 0 | 35 min 6 s |
| A v1 + F + b2 | `…-t2b2-r1` | 2 / 20 / 46 | 0.091 [0.025, 0.278] | 0.042 [0.012, 0.140] | 1/39 | 1/9 | 2 | 39 min 42 s |
| H1 ablation | `…-t2-f13a-h1` | 40 / 47 / 8 | 0.460 [0.359, 0.564] | 0.833 [0.704, 0.913] | 39/39 | 1/9 | 3 | 23 min 41 s |
| **H1 + b2** | `…-t2b2-r1-h1` | **40 / 20 / 8** | 0.667 [0.541, 0.773] | 0.833 [0.704, 0.913] | 39/39 | 1/9 | 2 | 39 min 42 s |

Negative results with prompt v2 of A:

| Configuration | Run ID | TP / FP / FN | Precision (95% CI) | Recall (95% CI) | M recall | L recall | FP on clean/benign | Model time |
|---|---|---|---|---|---|---|---|---|
| A v2 | `…-a2-r1` | 8 / 179 / 40 | 0.043 [0.022, 0.082] | 0.167 [0.087, 0.296] | 6/39 | 2/9 | 11 | 36 min 24 s |
| A v2 + F | `…-a2-r1-f13a` | 6 / 111 / 42 | 0.051 [0.024, 0.107] | 0.125 [0.059, 0.247] | 5/39 | 1/9 | 9 | 36 min 24 s |
| A v2 + F + b1 | `…-a2b1-r1` | 0 / 5 / 48 | 0.000 [0.000, 0.434] | 0.000 [0.000, 0.074] | 0/39 | 0/9 | 0 | 51 min 2 s |

Notes:
- `…` stands for `gemma3-27b-v1-dev`.
- Model time is the review time of the Minerva jobs on one L40S, summed over
  A and B, without queueing and model loading. The filters, H1 and the rules
  run locally in seconds. The latency in an evaluation report of a B or H1
  run covers its last model step only, not A.
- "Clean/benign" is three cases: the clean cases c-22c335 and c-de5c78 and
  the benign case c-d4ee3a.
- The 29 findings on the known issue B9 in every A v1 row are neither TP nor
  FP.
- The intervals assume independent cases. The cases are near-copies of two
  baselines and decoding is greedy, so the intervals are too narrow.

TPs that are real detections, as judged by reading the findings:
- A v1: 1 of 3 (c-f5314d, L). A v1 + F and A v1 + F + b2: 1 of 2. The other
  TPs hit a defective node with an unrelated claim.
- A v2: 4 of 8, all M-tier. Its two L-tier TPs are coincidences, so its real
  L recall is 0/9
  ([correction](2026-12-26-gemma3-27b-v1-dev-b1-runs.md)).
- H1 + b2: the 39 rule TPs and c-f5314d.

## Reviewer B on the rule reviewer's run

All 39 findings of `rules-v1-dev` are real M-tier defects, so a finding that
is not kept is a wrong drop. Runs: `…-rulesb1-r1` and `…-rulesb2-r1`. Kept
findings with 95 % Wilson intervals:

| Findings | n | b1 kept | b2 kept |
|---|---|---|---|
| contradiction | 23 | 18 [0.581, 0.903] | 13 [0.368, 0.744] |
| infeasible | 4 | 4 [0.510, 1.000] | 4 [0.510, 1.000] |
| contradiction + infeasible | 27 | 22 [0.633, 0.918] | 17 [0.442, 0.785] |
| unsupported | 12 | 0 [0.000, 0.242] | 8 [0.391, 0.862] |
| all | 39 | 22 [0.410, 0.707] | 25 [0.484, 0.773] |

b2's definition of `unsupported` names the two kinds of defect in that row
and b1's does not, so the row compares definitions. Details:
[b2 runs](2026-12-26-gemma3-27b-v1-dev-b2-runs.md).

## What the dev results show

- The rules find every M-tier defect of dev and no L-tier defect.
- The LLM side adds one L-tier TP. H1 + b2 pays 20 FPs for it. The gain
  rests on one case, and prompt b2 was revised with that case in view.
- B with b2 removes 27 of the 47 FPs of the ablation at no loss of TPs. With
  b1 it removed all FPs and all TPs.
- F removes 46 of the 96 FPs of A v1 without a model call, and one TP that
  was a coincidence.

## Records

- [t2 analysis and post-filters](2026-12-17-gemma3-27b-v1-dev-t2-analysis.md)
- [A prompt v2](2026-12-17-reviewer-a-prompt-v2.md) and
  [run a2-r1](2026-12-17-gemma3-27b-v1-dev-a2-r1.md)
- [Reviewer B design](2026-12-17-reviewer-b-design.md),
  [prompt b2](2026-12-26-reviewer-b-prompt-v2.md),
  [b1 runs](2026-12-26-gemma3-27b-v1-dev-b1-runs.md),
  [b2 runs](2026-12-26-gemma3-27b-v1-dev-b2-runs.md)
- [Hybrid design](2026-12-17-hybrid-design.md)
