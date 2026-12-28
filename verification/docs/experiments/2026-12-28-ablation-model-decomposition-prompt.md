# Ablation: model, decomposition and prompt tuning

Date: 2026-12-28. Approved by the author before the first job on test. **Only v1 dev
(43 cases) and tune (41).** It changes nothing in T1, T2 or T3
([test-configs.md](test-configs.md)), and its result is used only in the discussion
of [ADR 0005](../decisions/0005-decomposed-reviewer.md).

## Question

T3 differs from T2 in the model, in the decomposition and in the tuned prompts.
Which part of the gain comes from which?

## Columns

| Column | Reviewer | Prompt | After the reviewer |
|---|---|---|---|
| T2 | Gemma 3 27B, whole TARA | A v1 | F1 + F3a, then b2 (Gemma), then H1 |
| Ablation | Qwen3.6-35B-A3B with thinking, whole TARA | A v1 | the same as T2 |
| T3-v1 | the same Qwen, four checkers | v1 of each checker | overlap rule, F1 + F3a, H1; no B |
| T3 | the same Qwen, four checkers | feasibility v3, claim v2, rationale v1, control v1 | overlap rule, F1 + F3a, b3 (Qwen3.8-27B), H1 |

| Comparison | Shows |
|---|---|
| T2 and ablation | another model, with thinking and a longer context |
| Ablation and T3-v1 | decomposition |
| T3-v1 and T3 | prompt tuning |

The comparisons are made before B, because B differs between the columns. T2, the
ablation and T3 are also given after B.

## Settings of the ablation

- Config `experiments/ablation/qwen3.6-35b-a3b-a-b8192-c48k.json`: thinking budget
  8192, 4096 tokens for the answer as in T2, greedy, seed 295.
- **Context 49,152 instead of 32,768.** With the frozen context, only 23 of the 84
  cases pass the size check of reviewer A at this budget. The largest input is
  24,290 tokens by the estimate of reviewer A (about 22,000 to 22,700 by the
  characters per token measured with Qwen on other requests). A review of the
  whole TARA in one call and a large thinking budget exclude each other in 32k;
  the requests of the checkers fit.
- The job compares the context length that the model file states with the
  requested one, and stops before the first request if it is too short.
- `run_a.py` adds the thinking parameters to each request. Everything else is the
  code of step 10.

## T3-v1: composed from stored runs

No new model call. Runs `d-feas1-*-r1`, `d-claim1-*-r1`, `d-rat1-*-r1` and
`d-ctl1-*-r1`; composed as `d-v1prompts-{v1dev,tune}`.

- **Budgets:** feasibility v1 and claim v1 ran with a thinking budget of 4096,
  rationale v1 and control v1 with 8192. In T3 the claim checker has 8192. So T3-v1
  and T3 differ in two prompts and in the budget of one checker.
- rationale v1 and control v1 are the prompts of T3. Tuning concerns
  feasibility and claim only.

## Limits, fixed before the run

- A change of the model and the use of thinking are not separated.
- **"Not tuned" holds only in part for T3-v1.** feasibility v1 was written after the
  focused probe of both Qwen models. claim v1, rationale v1 and control v1 were
  written after the feasibility runs had been read. The gain from decomposition
  can therefore contain some prompt knowledge.
- Prompt A v1 was written for Gemma's runs, not for Qwen.
- The prompts of T3 were tuned on these two sets, so the gain from tuning is
  biased upwards.
- 39 L-tier defects in total, 9 in v1 dev and 30 in tune.

## Results known before the run

All from stored answers; each column includes the rules (H1).

| | T2 before B | T2 after b2 | T3-v1 before B | T3 before B | T3 after b3 |
|---|---|---|---|---|---|
| **v1 dev** TP/FP/FN | 40/47/8 | 40/20/8 | 47/166/1 | 48/11/0 | 48/0/0 |
| M recall | 39/39 | 39/39 | 39/39 | 39/39 | 39/39 |
| L recall | 1/9 | 1/9 | 8/9 | 9/9 | 9/9 |
| FP per case | 1.093 | 0.465 | 3.860 | 0.256 | 0.000 |
| **tune** TP/FP/FN | 5/53/29 | 4/11/30 | 28/155/6 | 33/8/1 | 33/0/1 |
| M recall | 4/4 | 4/4 | 4/4 | 4/4 | 4/4 |
| L recall | 1/30 | 0/30 | 24/30 | 29/30 | 29/30 |
| FP per case | 1.293 | 0.268 | 3.780 | 0.195 | 0.000 |

Known-issue findings are not counted as false positives.

## Runs

Not run yet.
