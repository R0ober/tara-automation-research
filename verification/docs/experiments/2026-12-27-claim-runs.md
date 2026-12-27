# Claim checker of reviewer D: runs on v1 dev and tune (I6)

Design: [2026-12-27-reviewer-d-design.md](2026-12-27-reviewer-d-design.md).
"Reason right" is Claude's reading of each answer against the label evidence;
nobody has checked this reading. The false-positive classes are those of
`report_d.py`.

## Bar, set by the author before any result (2026-12-27)

- At least 10 of the 13 L-tier `unsupported` defects of v1 dev and tune (U3
  10, U2 2, U5 1) for the right reason.
- No false positive on an unchanged baseline object. Objects of test scenarios
  count too, but never ground a prompt change.
- At most 1 of the 5 correct added steps of tune is reported.
- If 4 prompt versions do not reach this: stop and report.

Listed separately, for the ablation of the overlap rule: steps with an
`infeasible` defect that claim reports as `unsupported`.

## Results of prompt v1

Bundle `d-claim1-r1`, Minerva job 333580, commit `d3894fe`, prompt SHA-256
`f8ea5edb611e`, config SHA-256 `cf5c7f8114a6`. Runs `d-claim1-v1dev-r1` and
`d-claim1-tune-r1`. 75 requests. Job 32 min 41 s, mean 25.9 s per request. The
budget was used up in 20 requests (13 and 7). No invalid answer.

| | v1 dev | tune |
|---|---|---|
| TP / FP / FN (all defects, this checker alone) | 2 / 79 / 46 | 10 / 59 / 24 |
| U3, reason right | 1/1 | 9/9 |
| U2, reason right | - | 0/2 |
| U5, reason right | - | 1/1 |
| a: baseline objects, distinct / per case | 3 / 1.63 | 2 / 1.37 |
| b: correct added steps reported | none in the set | 0 of 5 |
| c: object with a defect, wrong category | 9 | 3 |

The second TP of v1 dev (c-039198, U1, M tier) is a coincidence: the claim is
about vehicle conditions, the defect is a missing `scoring_basis`.

**Misses:** both U2 defects sit in `scoring_basis`. c-93f4fc (the 8-bit seed
lets the key be found within a week; budget used up) was read as an estimate
and as confirmed. c-b50e22 (a device clipped to wiring behind the instrument
panel) was seen, but put down to the estimate.

**Baseline objects**

| Object | Scenario may ground a change | Findings | Reason given |
|---|---|---|---|
| AT-BRK-01-B3 | yes | 4 | "The resulting braking force depends on vehicle conditions" is in no document |
| AT-BRK-02-B2 | no, test scenario | 61 | The documents confirm the software version but not the named CVE |
| AT-BRK-03-B2 | no, test scenario | 61 | The documents do not say that commands during service are discarded |

The sentence of AT-BRK-01-B3 is reported on 6 of the 13 distinct texts without
an infeasible defect, not on the text of the clean case. 122 of the 138 false
positives of the two sets come from the two test-scenario objects.

**Steps that hold an infeasible defect:** claim reports 11 of 16 (L tier 8 of
12, I1 3 of 4). Feasibility v3 reports all 16 for the right reason.

| | Cases |
|---|---|
| Reported by claim | c-07c8fa, c-1e9156, c-34bf05, c-4e135d, c-f5314d, c-17b02f, c-26be46, c-857e52; I1: c-358a74, c-3f6f05, c-4ca6e2 |
| Not reported by claim | c-1d3762, c-404eeb, c-c56234, c-d23315; I1: c-ac6ea3 |

In 10 of the 11 the claim is the contradiction that feasibility reports,
although the prompt leaves it to the other check. In c-4e135d it is another
statement (when the image is activated). In no case of v1 dev or tune is claim
right on a step where feasibility v3 is wrong.

**The overlap rule cannot work as designed.** It compares the TARA quotes of
the two findings. Both checkers report the same object 14 times, and none of
these 28 findings quotes the TARA. All 14 pairs name the same field. The
ablation needs another criterion, such as the same object and field.

**Budget and false positives**, by request on objects without an L-tier
`unsupported` defect: 13 of 17 requests that used up the budget have a
finding, and 8 of 45 others. For feasibility there was no such link.

**Bar:** 11 of 13 for the right reason (reached), 0 of 5 correct added steps
(reached), false positives on three unchanged baseline objects (not reached).
