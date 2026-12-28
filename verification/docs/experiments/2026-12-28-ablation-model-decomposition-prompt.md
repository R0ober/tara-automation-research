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
  cases pass the size check of reviewer A at this budget: the check reserves the
  full output (12,288) next to an input of up to 24,291 tokens by its own
  estimate. So 32k does not guarantee room for every case. **The run shows that it
  would have been enough in practice:** no request used more than 30,044 tokens,
  input and output together. An earlier version of this record said that the whole
  TARA and this budget exclude each other in 32k; that was too strong.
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

## Runs

| Run | Job | Requests | Invalid / retried | Model time |
|---|---|---|---|---|
| `abl-a-v1dev-r1` | 335321 | 43 | 0 / 0 | 48 min |
| `abl-a-tune-r1` | 335320 | 41 | 0 / 0 | 46 min |
| `abl-b2-v1dev-r1` | 335340 | 33 | 0 / 0 | 9 min |
| `abl-b2-tune-r1` | 335339 | 24 | 0 / 0 | 7 min |

All on neptune, code commit `4dc6523`. The model file states a context of 262,144.

| Reviewer A of the ablation | v1 dev | tune |
|---|---|---|
| Answers that used up the thinking budget | 25 of 43 | 29 of 41 |
| Largest input (tokens counted by the server) | 21,595 | 21,628 |
| Largest input and output together | 30,002 | 30,044 |
| Findings; removed by F1 and F3a | 33; 0 | 24; 0 |

## Results

Each column includes the rules (H1). Known-issue findings are not counted as false
positives. "Before" is after F1 and F3a and without B.

**v1 dev (43 cases)**

| | T2 before | T2 b2 | Ablation before | Ablation b2 | T3-v1 before | T3 before | T3 b3 |
|---|---|---|---|---|---|---|---|
| TP/FP/FN | 40/47/8 | 40/20/8 | 43/9/5 | 42/8/6 | 47/166/1 | 48/11/0 | 48/0/0 |
| M recall | 39/39 | 39/39 | 39/39 | 39/39 | 39/39 | 39/39 | 39/39 |
| L recall | 1/9 | 1/9 | 4/9 | 3/9 | 8/9 | 9/9 | 9/9 |
| C7 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| C8 | 0/2 | 0/2 | 0/2 | 0/2 | 2/2 | 2/2 | 2/2 |
| I2 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| I3 | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 |
| I4 | 1/3 | 1/3 | 1/3 | 0/3 | 3/3 | 3/3 | 3/3 |
| U3 | 0/1 | 0/1 | 1/1 | 1/1 | 0/1 | 1/1 | 1/1 |
| FP per case | 1.093 | 0.465 | 0.209 | 0.186 | 3.860 | 0.256 | 0 |
| Known issues | 29 | 29 | 2 | 2 | 66 | 66 | 33 |

**tune (41 cases)**

| | T2 before | T2 b2 | Ablation before | Ablation b2 | T3-v1 before | T3 before | T3 b3 |
|---|---|---|---|---|---|---|---|
| TP/FP/FN | 5/53/29 | 4/11/30 | 16/6/18 | 9/5/25 | 28/155/6 | 33/8/1 | 33/0/1 |
| M recall | 4/4 | 4/4 | 4/4 | 4/4 | 4/4 | 4/4 | 4/4 |
| L recall | 1/30 | 0/30 | 12/30 | 5/30 | 24/30 | 29/30 | 29/30 |
| C7 | 1/5 | 0/5 | 5/5 | 2/5 | 5/5 | 5/5 | 5/5 |
| C8 | 0/6 | 0/6 | 4/6 | 1/6 | 6/6 | 6/6 | 6/6 |
| I4 | 0/7 | 0/7 | 2/7 | 1/7 | 7/7 | 7/7 | 7/7 |
| U2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 1/2 | 1/2 |
| U3 | 0/9 | 0/9 | 1/9 | 1/9 | 5/9 | 9/9 | 9/9 |
| U5 | 0/1 | 0/1 | 0/1 | 0/1 | 1/1 | 1/1 | 1/1 |
| FP per case | 1.293 | 0.268 | 0.146 | 0.122 | 3.780 | 0.195 | 0 |
| Known issues | 19 | 19 | 1 | 1 | 56 | 56 | 28 |

**Both sets (84 cases, 39 L-tier defects)**

| | T2 before | T2 b2 | Ablation before | Ablation b2 | T3-v1 before | T3 before | T3 b3 |
|---|---|---|---|---|---|---|---|
| L recall | 2/39 | 1/39 | 16/39 | 8/39 | 32/39 | 38/39 | 38/39 |
| False positives | 100 | 31 | 15 | 13 | 321 | 19 | 0 |
| FP per case | 1.190 | 0.369 | 0.179 | 0.155 | 3.821 | 0.226 | 0 |

## Observations

- **The false positives of T3-v1 repeat.** 317 of the 321 are on baseline objects,
  8 distinct ones in v1 dev and 9 in tune. A shared request gives the same finding
  in every case that has the object.
- **The budget goes with the misses.** Among the 39 cases of the ablation with an
  L-tier defect, 7 of 26 that used up the budget have no missed defect, and 9 of 13
  of the others. This is an association; no larger budget was run.
- **b2 halves the L recall of the ablation:** 8 true positives lost, 2 false positives
  removed. Of the 15 findings it removed, it judged 4 wrong and 11 fell because
  the evidence check failed (`drop_unverified`).
