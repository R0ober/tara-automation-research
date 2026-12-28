# 0005: Decomposed reviewer D with a second model as reviewer B

Status: Accepted

## The problem

In step 10 (ADR 0004) the rules find all 39 M-tier defects of v1 dev. The LLM
part, one request for a whole TARA, finds 1 of 9 L-tier defects and adds 20
false positives. A focused probe asked about one object at a time, at the same 9
positions. Gemma 3 27B found none of them for the right reason, Qwen3.6-35B-A3B
with thinking found 8. A focused question is therefore not enough by itself; the
model matters too.

The goals of this phase were an L-tier recall of at least 40% and at most 0.2
false positives per case on data that was not used for tuning, with no loss of
M-tier recall.

## Options considered

- Another prompt for the whole TARA. Prompt v2 of step 10 made the results
  worse.
- **Split the review into checkers, each with one question about one object, and
  use a model that can answer it.**
- Keep a finding only if two models report it. Not tested; the goals were
  reached without it.

## Decisions

All were made by the author.

### Checkers (`review/llm/reviewer_d.py`, `units.py`)

A program picks the objects and their context from the TARA JSON. Each checker
has one fixed category. The model only names the field, and reports an object
at most once.

| Checker | One unit | Category | Defects | Prompt | Thinking budget |
|---|---|---|---|---|---|
| feasibility | an attack step | `infeasible` | I2, I3, I4 | v3 | 4096 |
| claim | the text of an attack step | `unsupported` | U2, U3, U5 | v2 | 8192 |
| rationale | the ratings and `scoring_basis` of a node | `contradiction` | C7 | v1 | 8192 |
| control | a security requirement | `contradiction` | C8 | v1 | 8192 |

- **Boundary:** the documents state a condition and the step violates it:
  `infeasible`. The documents do not mention the matter: `unsupported`.
- rationale does not see the scores, because the rules check them in full.
- **Cache:** equal requests are asked once per run. The key is a hash of the
  model configuration and the full request, without a case ID. On v1 dev, 841
  units need 121 requests.
- **Evidence paths with list indices** are resolved by `evidence_v2.py`.
  `evidence.py` stays as it was in step 10.
- control did not reach its bar with v1 (14 false positives). v2 and v3 were
  worse by the count by reason over all objects (84 and 65), so v1 was taken and
  the rest left to reviewer B.

### Overlap rule (`review/llm/combine.py`)

If feasibility and claim report the same object and field, the `infeasible`
finding stays. A stated condition that the step violates says more than the
silence of the documents.

| Kept, without B | v1 dev TP/FP/FN | tune TP/FP/FN |
|---|---|---|
| **infeasible** | 48/11/0 | 33/8/1 |
| unsupported | 45/16/3 | 26/15/8 |
| both | 48/16/0 | 33/15/1 |

Giving both to B gives 48/0/0 and 33/1/1, against 48/0/0 and 33/0/1, for 12
more requests.

### Reviewer B b3 (`review/llm/reviewer_b_scoped.py`)

B checks each finding with both documents in full, the object, and the context
that the checker saw, instead of the whole TARA. Equal findings then share a
request. Prompt b3 is b2 with the new input, the boundary above, a definition of
a contradiction by a requirement, and "not a defect" rules on assumptions, open
evidence and requirements.

### Models

- **Checkers: Qwen3.6-35B-A3B. Reviewer B: Qwen3.8-27B.** Both with thinking,
  greedy. B has a thinking budget of 4096.
- B and the checkers are different models. This removes the self-check of ADR
  0004. They are of one family, so they can still share errors.

### Full configuration

rules + (four checkers -> F1 + F3a -> overlap rule -> B b3 -> F2)

The post-filters, the hybrid and its duplicate key are those of ADR 0004,
unchanged. In code the overlap rule runs before F1 and F3a. The order made no
difference, because the filters dropped nothing on v1 dev, tune and holdout.

### Dataset dev-ext

- v1 dev has only 9 L-tier defects, and the injector cannot generate enough
  more. New patches on the three dev scenarios give tune (30 L-tier defects, 41
  cases) and holdout (19, 30 cases), each with 5 correct added steps as
  controls. The split is by the fact or rule that a defect breaks.
- The author checked every patch, and the patches were frozen before any
  reviewer ran on them.
- **Departure from ADR 0003:** there is no cross-check by two annotator models.
  Claude argued against each patch instead, and the author decided the disputed
  ones.

Details: [plan](../experiments/2026-12-27-dev-ext-plan.md).

### Use of the holdout set

At most three looks were allowed. Only totals were read; no case, label or
finding of holdout was opened.

| Look | Date | What | Result |
|---|---|---|---|
| 1 | 2026-12-27 | feasibility v3 alone | 7/4/16; I4 7/7 |
| 2 | 2026-12-28 | full configuration and the step 10 baseline | below |
| 3 | - | not used | - |

The metrics and four criteria of look 2 were fixed before it, and all four were
reached. The configuration was not changed after it, so look 3 was not needed.
In look 2 all 32 answers of feasibility were identical to those of look 1.

## Results

Brackets are Wilson 95% intervals. "Gemma" is the main configuration of step 10
(H1 + b2).

| | v1 dev (43 cases) | tune (41) | holdout (30) |
|---|---|---|---|
| **TP/FP/FN: full** | 48/0/0 | 33/0/1 | **19/2/4** |
| Gemma | 40/20/8 | 4/11/30 | 5/9/18 |
| Rules alone | 39/0/9 | 4/0/30 | 4/0/19 |
| **L recall: full** | 9/9 [0.70, 1.00] | 29/30 [0.83, 0.99] | **15/19 [0.57, 0.91]** |
| Gemma | 1/9 [0.02, 0.44] | 0/30 [0.00, 0.11] | 1/19 [0.01, 0.25] |
| Rules alone | 0/9 | 0/30 | 0/19 |
| **M recall**, all three | 39/39 | 4/4 | 4/4 |
| **FP per case: full** | 0 | 0 | **0.067** |
| Gemma | 0.465 | 0.268 | 0.300 |
| **FP per case, upper bound: full** | 0.767 | 0.683 | 0.767 |
| Gemma | 1.140 | 0.732 | 0.733 |
| Correct added steps reported: full / Gemma | none in the set | 0 of 5 / 0 of 5 | 0 of 5 / 0 of 5 |
| Model time: full | 98 min | 120 min | 92 min |
| Gemma | 40 min | 36 min | 26 min |

The upper bound counts every finding on a known baseline issue as a false
positive.

L recall of the full configuration by operator:

| | I2 | I3 | I4 | C7 | C8 | U2 | U3 | U5 |
|---|---|---|---|---|---|---|---|---|
| v1 dev | 1/1 | 1/1 | 3/3 | 1/1 | 2/2 | - | 1/1 | - |
| tune | - | - | 7/7 | 5/5 | 6/6 | 1/2 | 9/9 | 1/1 |
| holdout | - | - | 6/7 | - | 4/4 | 0/2 | 4/4 | 1/2 |

## Consequences

The full configuration reaches the goals of the phase on holdout. It is one of
the three configurations frozen for test in
[test-configs.md](../experiments/test-configs.md).

### Limitations of the results

- **Tuning bias.** L recall falls from 97% on tune to 79% on holdout. The
  numbers of v1 dev and tune are not estimates of the performance on new data.
- **No false positive on v1 dev and tune is optimistic.** The rules of b3 were
  written from the false positives of these two sets.
- **Small samples.** Holdout has 19 L-tier defects, so one is about 5 percentage
  points, and 2 to 7 per operator. M recall on tune and holdout rests on 4
  defects of one operator, C4.
- **Reasons were not checked on holdout.** A true positive there means the right
  category and place.
- **The known-issue findings on holdout were not read.** The 21 findings may
  contain false positives, so the true rate lies between 0.067 and 0.767 per
  case.
- I2 and I3 rest on one defect each, both in v1 dev. C7 is not in holdout, and
  all 6 C7 defects of the other sets are on one object.

### Limitations of the data

- **A model wrote all patches.** Claude wrote the text of the dev-ext patches,
  reworded 13 of the holdout patches, and also wrote the checker prompts. One
  person checked the patches.
- **Holdout and tune share their baseline TARAs** and their kinds of mistakes.
  False positives on baseline objects are not an independent test. Holdout
  tests unseen defects, not unseen systems or kinds of defects.
- While look 2 was planned, a command also showed Claude the overview of the
  holdout themes. The configuration was already fixed.
- Qwen2.5, an earlier model of the family, was an annotator in the cross-check
  of the L labels of v1 (ADR 0003).

### Limitations of the reviewer

- **U2 is weak:** 1 of 4 over tune and holdout.
- **One I4 defect of holdout is lost after the checker.** feasibility alone
  finds 7 of 7, the full configuration 6. Reviewer B is the likely cause. This
  is an assumption; it was not looked up.
- **B is not stable** in three places:
  - it judges the same known issue differently on CSR-BRK-02.1 and
    CSR-BRK-03.1;
  - it gives the same text of one step in c-26be46 two categories;
  - in c-3fe6e6 it finds the right reason, but the output keeps the half wrong
    claim of the checker.
- **A wrong quote of B removes a real defect.** This happened to c-ac6ea3 (M
  tier, found by the rules). An L-tier finding can be lost in the same way.
- **The control prompt is sensitive.** One added rule changed the judgment on
  objects it was not about.
- With greedy decoding, equal requests gave equal answers, but a small change of
  the context can change a judgment (AT-BRK-01-B3 in c-9f43ef).
- **Cost:** 2.5 to 3.5 times the model time of the Gemma configuration (3.5 on
  holdout), about 3 min per case on one L40S.
- Not covered: scenario-level prose such as `risk_determination_rationale`, and
  a text that contradicts the documents without affecting how the step is
  carried out.

## Records

- Probe: [results](../experiments/2026-12-26-focused-probe-results.md)
- [Design](../experiments/2026-12-27-reviewer-d-design.md)
- Checkers: [feasibility](../experiments/2026-12-27-feasibility-runs.md),
  [claim](../experiments/2026-12-27-claim-runs.md),
  [rationale and control](../experiments/2026-12-27-rationale-control-runs.md)
- [Overlap rule and reviewer B](../experiments/2026-12-28-reviewer-b3-and-overlap.md)
- [Holdout look 2](../experiments/2026-12-28-holdout-look-2-plan.md)
