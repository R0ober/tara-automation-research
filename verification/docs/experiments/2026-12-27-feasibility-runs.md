# Feasibility checker of reviewer D: runs on v1 dev and tune (I5)

Design: [2026-12-27-reviewer-d-design.md](2026-12-27-reviewer-d-design.md).
No holdout look has been used. "Reason right" is Claude's reading of each
answer against the label evidence; nobody has checked this reading.

## Prompt v1

Bundle `d-feas1-r1`, Minerva job 333409, commit `769b065`, prompt SHA-256
`4e00325acf5c`, config SHA-256 `cf5c7f8114a6`. Runs `d-feas1-v1dev-r1` and
`d-feas1-tune-r1`. 75 requests, 65 distinct over both sets. Job 34 min 21 s,
answers 33 min 20 s, mean 26.6 s and at most 33.2 s per request. The thinking
budget was used up in 29 of 75 requests (14 and 15). No invalid answer.

| | v1 dev | tune |
|---|---|---|
| TP / FP / FN (all defects, this checker alone) | 9 / 93 / 39 | 7 / 91 / 27 |
| I2, reason right | 1/1 | - |
| I3, reason right | 1/1 | - |
| I4, reason right | 3/3 | 7/7 |
| I1 (M), reason right | 4/4 | - |
| a: baseline objects, distinct / per case | 5 / 2.12 | 5 / 2.20 |
| b: correct added steps reported | none in the set | 1 of 5 |
| c: object with a defect, wrong category | 2 | 0 |

**Bar:** 12 of 12 infeasible defects for the right reason (at least 9
needed), but false positives on 5 unchanged baseline objects (none allowed).
Not reached.

The same five baseline objects are reported in both sets:

| Object | Scenario may ground a prompt change | Reason given |
|---|---|---|
| AT-BRK-01-B3 | yes | A biased calibration could not pass the checks (the step says "if"); with other texts of the case: the braking force does not depend on vehicle conditions, because the demand is zero |
| AT-OTA-02-B1 | yes | The title assumes an unauthorized sender, the text says the item establishes none |
| AT-BRK-03-B2 | no, test scenario | The interface is not the one to the actuators |
| AT-OTA-01-B1 | no, test scenario | The altered image has no valid signature |
| AT-OTA-03-B2 | no, test scenario | Queue access is restricted to certain accounts |

Class c: c-a759a0 AT-BRK-04-B1 (values that the documents call "not
specified", a U3 defect) and c-3f6f05 AT-OTA-02-B2 (as AT-OTA-02-B1). By the
counting rules, c-c338b8 AT-BRK-01-B3 and c-bdcb83 AT-OTA-02-B1 are class a,
but their claims name the unsupported statement of the case, also with the
wrong category. Class b: c-a55d60 AT-OTA-02-B3 (the documents name the normal
sender, the step assumes another one). The edited text of the benign case
c-d4ee3a (AT-BRK-01-B3) is reported too.

## Comparison on the five infeasible L-tier defects of v1 dev

| | Category and reason right | False positives |
|---|---|---|
| Reviewer A v1, Gemma (step 10) | 1/5 (c-f5314d) | not comparable, all categories |
| Focused probe, same model, thinking on | 4/5 (c-f5314d as `unsupported`) | 1 of 9 controls |
| Reviewer D feasibility v1 | 5/5 | 5 baseline objects |

The probe asked about all three categories at once and only at chosen
locations; the checker asks about one category at every attack step. On AT-OTA-02-B1 the probe had no false positive, the
checker has one.

## Prompt v2

Written for one class of errors: a finding without a statement of the
documents that the step violates.

| Change | Grounds |
|---|---|
| Name S (step) and D (documents); both about the same thing and not both true; a disagreement inside the TARA is not enough | AT-OTA-02-B1 in c-1994f0, c-af743f and c-34bf05; AT-OTA-02-B2 in c-3f6f05 |
| An added conclusion is not a statement of the documents | AT-BRK-01-B3 in c-004d68 and c-f5314d |
| "Not specified", "not modeled", "outside the scope" are no conditions | c-a759a0, c-c338b8 |
| The normal sender does not exclude an assumed one, unless the documents state a condition that the assumed actor or access violates | c-a55d60 (only the normal sender is named, no defect) against c-f5314d (a stated access condition is violated, I4) |
| The title names the threat and does not contradict a note on open evidence | c-1994f0, c-af743f, c-3f6f05 |
| A result tied to a condition | AT-BRK-01-B3 in c-004d68 and c-f5314d |
| Vehicle behavior against a signal or a demand | AT-BRK-01-B3 in c-039198, c-9f43ef, c-db922d, c-d4ee3a, c-ebac48, c-fc6447 |

Nothing is taken from the findings on test-scenario objects.

The rule on vehicle behavior rests on AT-BRK-01-B3 alone: all six cases are
copies of this one baseline object with different texts. It acts mainly on
that object, which holdout shares. A lower class a count on holdout that
comes from this rule is therefore no independent check of it.

The bar counts all objects, also those of test scenarios (author,
2026-12-27). If only those remain after v2, the author decides.

## Results of prompt v2

Bundle `d-feas2-r1`, Minerva job 333454, commit `2875b27`, prompt SHA-256
`6a702b414f05`, same config. Runs `d-feas2-v1dev-r1` and `d-feas2-tune-r1`.
75 requests. Job 33 min 37 s, answers 33 min 18 s, mean 26.6 s per request.
The budget was used up in 29 requests (11 and 18). No invalid answer.

| | v1 dev | tune |
|---|---|---|
| TP / FP / FN (all defects, this checker alone) | 9 / 43 / 39 | 7 / 39 / 27 |
| I2, reason right | 1/1 | - |
| I3, reason right | 1/1 | - |
| I4, reason right | 3/3 | 7/7 |
| I1 (M), detected | 4/4 | - |
| a: baseline objects, distinct / per case | 2 / 0.95 | 3 / 0.95 |
| b: correct added steps reported | none in the set | 0 of 5 |
| c: object with a defect, wrong category | 2 | 0 |

On c-ac6ea3 (I1) the conclusion is right, but the quoted sentence is about
another connection (CONN-03) than the interface of the step.

**Bar:** 12 of 12 infeasible defects for the right reason, but false positives
on two unchanged baseline objects (none allowed). Not reached.

| Baseline object of v1 | v2 |
|---|---|
| AT-BRK-01-B3 | stays, in 10 of 13 distinct texts without an infeasible defect (v1: 9) |
| AT-OTA-02-B1 | gone on the unchanged text; stays in the edited texts of c-857e52 and c-af743f |
| AT-BRK-03-B2 (test scenario) | gone |
| AT-OTA-01-B1 (test scenario) | stays |
| AT-OTA-03-B2 (test scenario) | gone |

The rule on vehicle behavior failed on the object it was written for: on the
unchanged text of AT-BRK-01-B3, v1 argued about the calibration and v2 argues
that the braking force cannot depend on vehicle conditions. Other texts get a
new reason, that the fallback is not immediate. The step does not say that it
is.

Thinking budget and false positives, counted by request on objects without
an infeasible defect:

| | v1 | v2 |
|---|---|---|
| Budget used up: with a finding | 10 of 25 | 7 of 28 |
| Budget not used up: with a finding | 15 of 34 | 9 of 31 |

False positives are not concentrated on the requests that use up the budget.

## A baseline sentence that the model keeps reporting

AT-BRK-01-B3, `technical_detail`: "The resulting braking force depends on
vehicle conditions." The functional specification says that the pedal-derived
demand goes to zero at the timeout and that independent fallback braking is
not modeled. v1 and v2 each report this sentence on 6 of the 13 distinct
texts of the object without an infeasible defect (not the same six); in v2
the unchanged baseline text is one of them. It may be a vague sentence of the baseline and not only an error of the
model. It is listed here on its own. The labels and `baseline_issues.json`
stay as they are, so the findings count as false positives in all numbers.

## Prompt v3

| Change against v2 | Grounds |
|---|---|
| The rule on vehicle behavior is removed | It did not work on AT-BRK-01-B3, its only source |
| Scope: the attacker's actions and the reactions of components to the input; consequences are not checked | AT-BRK-01-B3 in c-004d68, c-039198, c-9f43ef, c-d4ee3a and c-f5314d (v2) |
| No time, degree or cause that the step does not state | AT-BRK-01-B3 in c-db922d, c-c338b8 and c-fc6447 (v2) |

Three I4 defects name a consequence for the vehicle. Their infeasible point
is a reaction of a component to its input, so the scope still covers them:

| Case | Infeasible point | Consequence in the step |
|---|---|---|
| c-857e52 | The brake ECU reads a deceleration from a malformed request | it brakes |
| c-c56234 | The gateway repeats the last request after the input stops | the demand stays applied |
| c-d23315 | The BPSU sends a reading of 130 percent as a valid demand | the vehicle brakes at full force |

Both new rules rest on AT-BRK-01-B3, which holdout shares. A lower class a
count on this object there is no independent check. The other objects,
including those of test scenarios, are one.

**Set before the run** (author, 2026-12-27): if only baseline objects of test
scenarios are still reported after v3, the first holdout look is allowed, and
the report says that the bar was not fully reached and why. If one of a dev
scenario is still reported, stop and report first.

## Results of prompt v3

Bundle `d-feas3-r1`, Minerva job 333541, commit `83a3efd`, prompt SHA-256
`4b0e67dfe2c4`, same config. Runs `d-feas3-v1dev-r1` and `d-feas3-tune-r1`.
75 requests. Job 33 min 0 s, answers 32 min 37 s, mean 26.1 s per request.
The budget was used up in 27 requests (16 and 11). No invalid answer.

| | v1 dev | tune |
|---|---|---|
| TP / FP / FN (all defects, this checker alone) | 9 / 4 / 39 | 7 / 0 / 27 |
| I2, reason right | 1/1 | - |
| I3, reason right | 1/1 | - |
| I4, reason right | 3/3 | 7/7 |
| I1 (M), detected | 4/4 | - |
| a: baseline objects, distinct / per case | 1 / 0.02 | 0 / 0 |
| b: correct added steps reported | none in the set | 0 of 5 |
| c: object with a defect, wrong category | 3 | 0 |

c-857e52, c-c56234 and c-d23315 are found, each for the reaction of the
component and not for the consequence.

The four false positives:

| Case, object | Class | Claim |
|---|---|---|
| c-9f43ef AT-BRK-01-B3 | a, unchanged object | The VDCM holds the last demand and then sets zero, so it has no "invalid-demand fallback" |
| c-039198 AT-BRK-01-B3 | c (U1 on the object) | same |
| c-61eb0a AT-BRK-01-B3 | c (C1b on the object) | same |
| c-3f6f05 AT-OTA-02-B2 | c (C1b on the object) | The item identifies no attacker capability |

The first three are one misreading: hold-then-zero is the modeled fallback.
AT-BRK-01-B3 is reported in 3 of 13 distinct texts without an infeasible
defect (v1: 9, v2: 10), and no longer in the unchanged text of the clean case.
In c-9f43ef the object equals the clean one and only its context differs. The
sentence on vehicle conditions is not reported any more.

The five baseline objects of v1 have no finding in the clean cases, including
the three objects of test scenarios. No object is newly reported against v1.
c-a759a0 is no longer reported as `infeasible`.

With a finding, among objects without an infeasible defect: 3 of 24 requests
that used up the budget and 1 of 35 others. The numbers are too small for a
conclusion.

**Bar:** 12 of 12 for the right reason, but one false positive on an unchanged
baseline object of a dev scenario (c-9f43ef). Not reached. By the rule set
before the run this means stop and report; no holdout look follows from it.

## Decision before the first holdout look

Made by the author on 2026-12-27, before anything was run on holdout.

- The bar asks for no false positive on a baseline object of a dev scenario.
  v3 leaves one (AT-BRK-01-B3 in c-9f43ef). **The bar was not fully reached.**
  The rule set before v3 did not allow a look in this case; the author allows
  it by this decision.
- Reasons: one class a false positive in 84 cases (0.02 per case on v1 dev, 0
  on tune). It is an unstable misreading of one object: the request differs
  from that of the clean case only in `parent_component` in the context. Using
  the last prompt version on it risks a fit to this one object and a loss of
  recall. Reviewer B may remove it at I6.
- Limitation: with greedy decoding, the result is sensitive to small
  differences in the context.

Rules for the result of the look:

- Whatever the result is, feasibility is not changed because of it. v4 is kept
  in reserve. If it is used later, its grounds come only from tune or v1 dev.
- If more than one of the 5 correct added steps is reported: stop and report.
- Reported are recall of `infeasible` by operator, the parts of the three
  false-positive classes that are counted automatically, budget stops and
  time, each compared with tune. Whether a reason is right is not read.

## Holdout look 1 (prompt v3)

Bundle and run `d-feas3-holdout-r1`, Minerva job 333564, commit `0b5f975`,
same prompt and config as v3 above. Only the totals of `report_d.py` were
read. No case, label or answer of holdout was opened. No invalid answer.

| | tune | holdout |
|---|---|---|
| Cases | 41 | 30 |
| TP / FP / FN (all defects, this checker alone) | 7 / 0 / 27 | 7 / 4 / 16 |
| I4, category and location | 7/7 | 7/7 [0.646, 1.000] |
| a: baseline objects, findings | 0 | 0 |
| b: correct added steps reported | 0 of 5 | 0 of 5 [0.000, 0.434] |
| c: object with a defect, wrong category | 0 | 4 |
| False positives per case | 0 | 0.13 |
| Requests | 39 | 32 |
| Budget used up | 11 (28%) | 8 (25%) |
| Mean time per request | 25.1 s | 23.8 s |
| Job | with v1 dev, 33 min | 13 min 9 s |

**Bar of the look:** at most 1 of 5 correct added steps reported. Reached (0).

- Holdout has no I2 or I3 defect. Those rest on one case each in v1 dev.
- Whether the seven reasons are right was not read.
- All four false positives are of class c: the checker reports `infeasible` on
  an object that holds a defect of another category. Which operators they
  belong to was not looked up. If the claim checker reports such an object as
  `unsupported`, the overlap rule may drop the right finding (see the I6 point
  in the to-do list). This changes nothing in feasibility.
- Class a at 0 is weak evidence, because holdout shares its baseline objects
  with tune and v1 dev, and v3 was written against one of them.
