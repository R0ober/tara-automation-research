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

## Decisions after v1 (author, 2026-12-27)

- If only the two test-scenario objects are left after v2, no prompt is
  changed for them. They go to reviewer B, and the report says that the bar
  was not fully reached. Both objects are in the baseline of the brake system,
  so they come back in every test case of that system. At the volume of v1
  this is about 2 false positives per such case. After the B run of I6, the
  report states how many of them B removes.
- Findings overlap if they name the same object and the same field.

## Prompt v2

| Change | Grounds |
|---|---|
| What happens to the vehicle is not checked; parts and component behavior are, also next to such a result | AT-BRK-01-B3 in c-db922d, c-9f43ef, c-d4ee3a, c-f5314d. The second half keeps c-c338b8 and c-f45382 |
| `scoring_basis`: the ratings are estimates, the facts about the item behind them are checked | c-b50e22, c-93f4fc (U2, both missed by v1) |
| Known vulnerability: that it affects an installed version is supported; the way to reach it and its consequence need support | c-212f47 (U5; the note of its patch states this principle) |

On the third change: v1 already found c-212f47 for the right reason, so this
case supports the principle but shows no error. The error that the change
answers was seen on AT-BRK-02-B2, an object of a test scenario. Among the
findings of `gemma3-27b-v1-dev-a2-r1`, the only two of the kind "the item
definition does not mention this CVE" are on AT-BRK-02-B2 and AT-OTA-03-B1,
both of test scenarios, and no dev scenario of the two baselines names a CVE.
So if AT-BRK-02-B2 disappears in v2, this is no independent sign of
generalization.

Limitation of the third change: the documents give the installed version, but
not the versions that a CVE affects. Whether the version is affected is
therefore judged from the model's own knowledge of the CVE and can be wrong.

## Budget experiment

v2 runs twice: with the thinking budget of 4096 and with 8192 (config
`minerva-qwen3.6-35b-a3b-d-b8192.json`, `max_tokens` 10240 instead of 6144, so
the room for the answer stays 2048). The budget is no prompt version. The
report lists both side by side with the link between budget stops and false
positives.

## Results of prompt v2, both budgets

Bundle `d-claim2-r1`, Minerva job 333643, commit `62200b4`, prompt SHA-256
`36d2c79dd677`, config SHA-256 `cf5c7f8114a6` (4096) and `f74ae7ca10ee`
(8192). Runs `d-claim2-{v1dev,tune}-b{4096,8192}-r1`. 150 requests, job
66 min 52 s, no invalid answer.

| | v1 (4096) | v2, 4096 | v2, 8192 |
|---|---|---|---|
| TP / FP / FN v1 dev | 2 / 79 / 46 | 1 / 6 / 47 | 1 / 6 / 47 |
| TP / FP / FN tune | 10 / 59 / 24 | 11 / 7 / 23 | 11 / 7 / 23 |
| FP per case, v1 dev / tune | 1.84 / 1.44 | 0.14 / 0.17 | 0.14 / 0.17 |
| U3, reason right | 10/10 | 10/10 | 10/10 |
| U2, reason right | 0/2 | 1/2 | 1/2 |
| U5, reason right | 1/1 | 1/1 | 1/1 |
| a: unchanged baseline objects, distinct | 3 | 0 | 0 |
| a: baseline objects with edited text | 0 | 1 | 1 |
| b: correct added steps reported | 0 of 5 | 0 of 5 | 0 of 5 |
| c: object with a defect, wrong category | 12 | 12 | 12 |
| Budget used up (of 75) | 20 | 16 | 0 |
| Mean / longest request | 25.9 s / 35.9 s | 25.9 s / 35.9 s | 27.2 s / 60.0 s |

**Bar:** reached with both budgets. 12 of 13 for the right reason, no false
positive on an unchanged baseline object, 0 of 5 correct added steps.

**U2:** c-b50e22 is now found, with the field `scoring_basis`. c-93f4fc is
still missed with both budgets. Its request does not use up the budget, and
its analysis does not mention the sentence that the key is found within one
week.

**Baseline objects:** the vague sentence of AT-BRK-01-B3 is no longer reported
in any case. The five findings left on this object are on defects (U3 in
c-9ccc70, c-c338b8, c-ebac48, c-fc6447; I1 in c-4ca6e2, class c).
AT-BRK-02-B2 and AT-BRK-03-B2 have no finding (61 each in v1), so there is
nothing of them left for reviewer B. The change on AT-BRK-02-B2 is no
independent sign of generalization (see above). No change was aimed at
AT-BRK-03-B2, so why its findings disappeared is not known.

The one class a finding is AT-OTA-02-B1 in c-1e9156. The patch of this case
also edited this object: "The brake ECU does not verify the sender of a
request." The model reports that the documents only say that SecOC MAC
verification is disabled. v1 did not report it.

**Steps that hold an infeasible defect:** claim reports 12 of 16 (L tier 10 of
12, I1 2 of 4). These are all 12 findings of class c. Not reported: c-07c8fa,
c-34bf05; I1 c-3f6f05, c-ac6ea3. In all 12, feasibility v3 has a finding on
the same object and the same field. The analyses often call the text a
contradiction and report it all the same, so v2 does not keep the boundary to
the other check better than v1.

**Budget:** the larger budget took effect. The 59 requests that did not use up
4096 gave the same text in both runs. The other 16 all thought further and
none used up 8192. Every finding is on the same object and field in both runs;
only the wording of c-b50e22 differs. Among requests on objects without an
L-tier `unsupported` defect, 4 of 13 that used up 4096 have a finding, and 9
of 49 others (v1: 13 of 17 and 8 of 45). Since the same findings come back with
8192, stopping at the budget did not cause them. All requests together took
1944 s with 4096 and 2041 s with 8192 (5 % more).

## Decision after v2 (author, 2026-12-27)

- claim is fixed at prompt v2 with the budget of 8192 (config
  `minerva-qwen3.6-35b-a3b-d-b8192.json`). feasibility stays at v3 with 4096.
- The findings on AT-BRK-03-B2 disappeared although no change was aimed at it.
  The object belongs to a test scenario and never grounded a change, so this
  may be used as evidence that the rules of v2 generalize. It is one object
  with one text, and which rule had this effect is not known.
- AT-BRK-02-B2 is no independent evidence, as agreed before the run.
