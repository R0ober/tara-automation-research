# 0005: Decomposed reviewer D

Status: Draft. The sections are added as the decisions are made; the ADR is
completed at I7.

## Overlap of infeasible and unsupported findings

**Decision (author, 2026-12-28):** if feasibility and claim report the same
object and field, the infeasible finding is kept and the unsupported one is
dropped.

**Problem.** Both checkers read `technical_detail` of an attack step. A step
that violates a stated condition often also uses something that no document
mentions, so both report it. Only one category is right.

**Options.** Keep infeasible; keep unsupported; keep both; give both to
reviewer B, which may recategorize.

**Rationale.** A stated condition that the step violates says more than the
silence of the documents. The ablation agrees. Chain: rules + (checkers -> F1 +
F3a -> F2), without B:

| Set | Kept | TP/FP/FN | L recall | FP per case |
| --- | --- | --- | --- | --- |
| v1 dev | infeasible | 48/11/0 | 9/9 | 0.256 |
| v1 dev | unsupported | 45/16/3 | 6/9 | 0.372 |
| v1 dev | both | 48/16/0 | 9/9 | 0.372 |
| tune | infeasible | 33/8/1 | 29/30 | 0.195 |
| tune | unsupported | 26/15/8 | 22/30 | 0.366 |
| tune | both | 33/15/1 | 29/30 | 0.366 |

M recall is 39/39 and 4/4 in every row. All 12 removed findings (5 on v1 dev,
7 on tune) are false positives.

**Limitations.**
- The prompts were tuned on both sets, so the recall is biased upwards.
- All 12 pairs sit on steps with an infeasible defect. No pair on a step with
  an unsupported defect was seen, so the cost of the rule in that case is not
  measured. c-a759a0 (U3), for which the rule was doubted, has no pair any
  more, because feasibility v3 does not report it.

Details: `docs/experiments/2026-12-28-reviewer-b3-and-overlap.md`.

## Full configuration

**Decision (author, 2026-12-28):** rules + (feasibility v3 / claim v2 /
rationale v1 / control v1 -> F1 + F3a -> keep infeasible -> B b3 -> F2). The
checkers use Qwen3.6-35B-A3B, B uses Qwen3.8-27B.

| Set | TP/FP/FN | M recall | L recall | FP per case | FP per case without B |
| --- | --- | --- | --- | --- | --- |
| v1 dev | 48/0/0 | 39/39 | 9/9 | 0 | 0.256 |
| tune | 33/0/1 | 4/4 | 29/30 | 0 | 0.195 |

**Rationale.** B removes all 19 false positives and no true positive of the full
configuration. Giving both overlapping findings to B is not better (one false
positive on tune) and costs 12 more requests. control stays at v1, although it
missed its bar, because B removes its 14 false positives.

**Limitations.**
- No false positive is an optimistic result: the rules of b3 rest on the false
  positives of these two sets.
- B is not stable: it judges the same known issue differently on CSR-BRK-02.1
  and CSR-BRK-03.1, gives one step of c-26be46 two categories, and leaves the
  half wrong claim of c-3fe6e6 as it is.
- A wrong quote of B removed a real defect, c-ac6ea3 (M tier). The rules find
  it, but an L-tier finding could be lost in the same way.

## Use of the holdout set

**Decision (author, 2026-12-28), before look 2:** after look 2 the configuration
is in principle not changed. A change may rest on v1 dev or tune only, and look
3 must then test it. Without a change, look 3 is not used. Plan:
`docs/experiments/2026-12-28-holdout-look-2-plan.md`.
