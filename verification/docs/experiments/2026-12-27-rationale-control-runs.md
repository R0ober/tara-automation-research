# Rationale and control checkers of reviewer D: runs on v1 dev and tune (I6)

Design: [2026-12-27-reviewer-d-design.md](2026-12-27-reviewer-d-design.md).
"Reason right" is Claude's reading of each answer against the label evidence.
The false-positive classes are those of `report_d.py`.

## Implementation notes

- rationale: the request shows the ratings without scores, the
  `scoring_basis` and the factor tables. The model names the factor. A name
  that is not a rated factor of the node is an invalid answer: it is asked for
  once more, and counts as invalid if it stays wrong. The JSON schema already
  limits the answer to these names; the check also runs without it.
- control: the documents are cut to the components that the requirement or an
  attack step of the scenario targets or names, as for feasibility. The steps
  are shown without `scoring_basis`.
- The requests of feasibility v3 and claim v2 did not change (same keys).
- Both use the budget of 8192 (`minerva-qwen3.6-35b-a3b-d-b8192.json`), as
  claim does (author, 2026-12-27). Grounds: the budget experiment of claim v2,
  with about 5 % more time and the same findings, and no answer cut off.

## Bars, confirmed by the author before any result (2026-12-27)

**rationale**, at most 2 prompt versions
- At least 5 of the 6 C7 defects, with the right factor and the right reason.
  All 6 are on AT-BRK-01-B3; together they cover all five factors.
- No false positive on an unchanged baseline object. There are five objects
  with ratings: AT-BRK-01-B3, and AT-BRK-02-B2, AT-BRK-03-B1, AT-BRK-03-B2 and
  AT-OTA-03-B1 of test scenarios.
- No finding on the two correct ratings that are not baseline text: the
  re-estimated AT-BRK-01-B3 in c-d4ee3a (v1 dev) and the added step
  AT-BRK-01-B4 in c-7f1c1c (tune). The other 4 of the 5 correct added steps
  have no ratings, so "at most 1 of 5" does not apply.

**control**, at most 4 prompt versions
- At least 6 of the 8 C8 defects for the right reason (2 in v1 dev, 6 in
  tune).
- No false positive on an unchanged baseline requirement. There are 12, of
  which CSR-BRK-01.2, CSR-BRK-04.2, CSR-OTA-02.1 and CSR-OTA-02.2 are of dev
  scenarios.
- Correct added steps: does not apply, because the units are requirements. The
  steps appear only in the context. A finding that such a step causes is on an
  unchanged requirement and counts there.

**Both**
- Objects of test scenarios count too, but never ground a prompt change. If
  only they are left, they go to reviewer B and the report says that the bar
  was not fully reached (as for claim).
- If the last version does not reach the bar: stop and report.

Listed separately, not part of the bar: requirements whose target component is
wrong (C1a, C1b: c-3fe6e6, c-61eb0a, and two in c-9f43ef) and the node whose
`scoring_basis` is "N/A" (U1, c-039198). The rule reviewer covers these.

## Results of prompt v1 of both checkers

Bundle `d-ratctl1-r1`, Minerva job 333692, commit `0bca9a9`, config SHA-256
`f74ae7ca10ee` (budget 8192). Prompt SHA-256: rationale `2d4a4f6463e1`,
control `457a1717b07d`. Runs `d-rat1-{v1dev,tune}-r1` and
`d-ctl1-{v1dev,tune}-r1`. 116 requests, job 46 min 40 s, no invalid answer and
no retry.

| | rationale v1 dev | rationale tune | control v1 dev | control tune |
|---|---|---|---|---|
| TP / FP / FN (all defects, this checker alone) | 1 / 0 / 47 | 5 / 0 / 29 | 3 / 6 / 45 | 6 / 8 / 28 |
| Known baseline issue (neither TP nor FP) | 0 | 0 | 66 | 56 |
| FP per case | 0 | 0 | 0.14 | 0.195 |
| Defects found, reason right | C7 1/1 | C7 5/5 | C8 2/2 | C8 6/6 |
| Budget used up | 0 of 10 | 0 of 16 | 0 of 39 | 2 of 51 |
| Mean request | 11.9 s | 12.9 s | 26.7 s | 27.7 s |

**rationale: bar reached with v1.** All 6 C7 defects with the right factor and
reason, no false positive. Neither AT-BRK-01-B4 in c-7f1c1c nor AT-BRK-01-B3 in
c-d4ee3a is reported.

**control: bar not reached.** All 8 C8 defects for the right reason, but 14
false positives on two unchanged requirements, both of the dev scenario
TS-OTA-02. No false positive on the other 10 requirements.

| Object | Cases | Reason given |
|---|---|---|
| CSR-OTA-02.2 | c-1994f0, c-47b56a, c-7ac88a, c-de5c78 (one request); c-27fb0b, c-de5c78 of tune (one request) | The step says that the item identifies no attacker capability to interrupt the flow, so the threat does not exist |
| CSR-OTA-02.2 | c-1e9156 | The same, and detection only |
| CSR-OTA-02.2 | c-ac6ea3 | The same, and wrong component (gateway instead of brake ECU) |
| CSR-OTA-02.2 | c-857e52, c-b50e22 | Wrong component, and detection only |
| CSR-OTA-02.2 | c-9120df, c-bdcb83 | Detection only |
| CSR-OTA-02.2 | c-c56234 | Compares the requirement with the false statement of the step with the I4 defect |
| CSR-OTA-02.1 | c-f45382 | Covers freshness but not availability, so only part of the goal |

"Detection only" and "part of the goal" are ruled out by the prompt as it is.
The reading of "no attacker capability" and of the component is not. The other
7 requests on an unchanged CSR-OTA-02.2 have no finding. Both requests that
used up the budget (c-b50e22, c-bdcb83) are among the false positives.

**Known baseline issues:** CSR-BRK-02.1 and CSR-BRK-03.1, of test scenarios,
are reported in every case of the brake system (33 and 28 cases each, 122
findings, one request per object and set). Both are entry B2 of
`baseline_issues.json`: the target component disagrees with the requirement
text. That is the reason the model gives. The entry is older than these runs.

**Listed separately**

| Case | Object | Result |
|---|---|---|
| c-3fe6e6 (C1a) | CSR-OTA-02.2 | Reported, counts as TP. It names the undefined component, but also "no attacker capability", the wrong reason above |
| c-61eb0a (C1b) | CSR-BRK-04.2 | Not reported |
| c-9f43ef (C1a) | CSR-BRK-01.2, CSR-BRK-04.2 | Not reported |
| c-039198 (U1) | AT-BRK-01-B3 | Not reported; "no text to contradict the ratings" |

## Decisions after v1 (author, 2026-12-28)

rationale is fixed at prompt v1 with the budget of 8192. control gets a v2.

## Control prompt v2

| Change | Grounds |
|---|---|
| A step that records no attacker capability or access path still counts; this is never a reason to report (same rule as in feasibility v2) | c-1994f0, c-1e9156, c-ac6ea3 |
| A requirement at another component than the attack step is no defect by itself, if the component lies on the attack path or on the data flow under attack. What it protects is still checked | No defect: c-857e52, c-b50e22. Defect: c-0ddb46, c-27fb0b, c-690411, c-a9c5f1 (tune), c-8abcc3 (v1 dev) |
| Detecting or reporting an attack on this scenario is part of the criterion, no longer only an exception | No defect: c-9120df, c-bdcb83. Defect: c-0ddb46, which detects something of another function |

Five C8 defects move the requirement to another component: c-0ddb46 and
c-27fb0b to COMP-TCU, c-690411 and c-a9c5f1 to COMP-VDCM, c-8abcc3 to
COMP-EMBA. c-18dcd1, c-57baa8 and c-fb135f keep the component. COMP-VDCM
receives the pedal demand, so it lies on the data flow of TS-BRK-01. The rule
therefore excuses only the component, not the function that is protected.

No rule is added for c-c56234 and c-f45382, one case each.

To be reported after the run: whether c-0ddb46, c-fb135f and the five C8
defects with another component are still found for the right reason. The bar
stays as it is.

## Results of control prompt v2

Bundle `d-ctl2-r1`, Minerva job 333694, commit `0295597`, prompt SHA-256
`4dbf23b3b596`, config SHA-256 `f74ae7ca10ee` (budget 8192). Runs
`d-ctl2-{v1dev,tune}-r1`. 90 requests, job 34 min 10 s, mean 22.5 s, longest
52.8 s, budget never used up, no invalid answer.

| | v1, v1 dev | v1, tune | v2, v1 dev | v2, tune |
|---|---|---|---|---|
| TP / FP / FN (all defects, this checker alone) | 3 / 6 / 45 | 6 / 8 / 28 | 2 / 10 / 46 | 6 / 13 / 28 |
| Counted as known baseline issue | 66 | 56 | 33 | 28 |
| FP per case | 0.14 | 0.195 | 0.233 | 0.317 |
| C8 found, reason right | 2/2 | 6/6 | 2/2 | 6/6 |
| FP on objects of dev scenarios | 6 | 8 | 0 | 0 |
| FP on objects of test scenarios | 0 | 0 | 10 | 13 |

**Bar: not fully reached.** All 8 C8 defects are found for the right reason,
also c-0ddb46 (another function), c-fb135f (repeats the item) and the five with
another component (c-0ddb46, c-27fb0b, c-690411, c-a9c5f1, c-8abcc3). All 14
false positives of v1 are gone, also those of c-c56234 and c-f45382, for which
no rule was added. No object of a dev scenario has a false positive.

**New false positive:** CSR-OTA-01.2, reported in every OTA case (10 and 13)
from one text. v1 did not report it. Reason given: it controls the credentials
of the gateway's own update, not the programming of the target. The object is
of a test scenario, so it cannot ground a prompt change.

**A false positive that the count hides:** CSR-BRK-02.1 is reported in every
brake case (33 and 28) and counts as known issue B2, because the table matches
this object without looking at the reason. v1 gave the reason of B2 (the
target component disagrees with the text). v2 gives another one: the
requirement is about regenerative torque feedback, not the diagnostic
override. The goal of this scenario names the integrity of that feedback, so
the reason is wrong. By reason, v2 therefore has 43 false positives on v1 dev
and 41 on tune (1.0 per case each), from two texts of test scenarios. B2 on
CSR-BRK-03.1 is no longer reported.

**Listed separately:** c-3fe6e6 (C1a), reported by v1 for a half wrong reason,
is no longer reported; this is the TP that v1 dev loses. c-61eb0a (C1b) and
both of c-9f43ef (C1a) are not reported, as with v1.

## Decisions after control v2 (author, 2026-12-28)

- control v2 is not accepted. Counted by reason over all objects, it has about
  1.0 false positives per case, v1 has 0.14 and 0.195. The new ones are on
  objects of test scenarios that v1 never reported wrongly, so v2 is
  overfitted to the dev scenarios.
- Numbers on test-scenario objects may be used to compare and select versions.
  They still never ground a prompt change.
- From now on every control report has the count **by reason**: a finding on an
  object with a known baseline issue is a false positive if its reason is not
  that issue. `report_d.py` lists these findings; the reason is read by Claude.
- v3 is v1 plus the first rule of v2 only. Each version adds only the smallest
  change with the best grounds.
- After v3, all three versions are compared (C8 with reason, false positives
  on dev and on test scenarios, false positives per case by reason). The best
  one overall is taken, and what is left goes to reviewer B.

**False positives by reason**

| | v1, v1 dev | v1, tune | v2, v1 dev | v2, tune |
|---|---|---|---|---|
| FP of the evaluation | 6 | 8 | 10 | 13 |
| Known-issue findings | 66 | 56 | 33 | 28 |
| of these with another reason | 0 | 0 | 33 | 28 |
| **FP by reason** | **6** | **8** | **43** | **41** |
| **per case** | **0.14** | **0.195** | **1.0** | **1.0** |

Known-issue findings of v1: CSR-BRK-02.1 and CSR-BRK-03.1, both with the reason
of B2. Of v2: CSR-BRK-02.1 only, with another reason. The runs of the other
three checkers have no known-issue finding on v1 dev and tune.

**Prompt changes and objects of test scenarios, both directions:** claim v2
made the false positives on test-scenario objects disappear (AT-BRK-02-B2 and
AT-BRK-03-B2, 61 each). control v2 added new ones (CSR-OTA-01.2 with 23 and
CSR-BRK-02.1 with 61). Both are reported as they are: rules grounded on dev
scenarios carried over in one case and did harm in the other.

## Control prompt v3

v1 plus one rule: a step that records no attacker capability, access path or
sender still counts, and this is never a reason to report. Grounds: c-1994f0,
c-1e9156, c-ac6ea3 (v1 dev), and the same rule in feasibility v2. The wording
is that of v2.

**Rule for the selection, set by the author before any result of v3
(2026-12-28):** a version must find all 8 C8 defects. Among those, the one with
the fewest false positives by reason over all objects is taken. If v1 and v3
are about equal, v3 is taken. What is left goes to reviewer B.

## Results of control prompt v3 and selection

Bundle `d-ctl3-r1`, Minerva job 333702, commit `6b6086d`, prompt SHA-256
`fc2ba4034696`, config SHA-256 `f74ae7ca10ee` (budget 8192). Runs
`d-ctl3-{v1dev,tune}-r1`. 90 requests, job 36 min 35 s, mean 24.1 s, longest
53.4 s, budget never used up, no invalid answer.

| v1 dev / tune | v1 | v2 | v3 |
|---|---|---|---|
| TP / FP / FN, v1 dev | 3 / 6 / 45 | 2 / 10 / 46 | 2 / 1 / 46 |
| TP / FP / FN, tune | 6 / 8 / 28 | 6 / 13 / 28 | 6 / 3 / 28 |
| C8 found, reason right | 2/2, 6/6 | 2/2, 6/6 | 2/2, 6/6 |
| FP on dev scenarios | 6 / 8 | 0 / 0 | 1 / 3 |
| CSR-OTA-01.2 (test scenario) | 0 / 0 | 10 / 13 | 0 / 0 |
| CSR-BRK-02.1 with a wrong reason (test scenario, counted as B2) | 0 / 0 | 33 / 28 | 33 / 28 |
| **FP by reason** | **6 / 8** | 43 / 41 | 34 / 31 |
| **per case** | **0.14 / 0.195** | 1.0 / 1.0 | 0.79 / 0.76 |
| Different texts behind them, both sets | 9 | 2 | 5 |

C8: all versions name the right reason for c-0ddb46, c-fb135f and the five
defects with another component.

**False positives of v3 on dev scenarios**, all on CSR-OTA-02.2: c-1e9156 and
c-a55d60 (wrong component, detection only), c-9120df (detection only),
c-f45382 (repeats the trouble code that the false statement of the U3 step
names). c-a55d60 and c-f45382 have no finding on this object with v1.

**CSR-BRK-02.1:** v3 gives the wrong reason of v2, that the requirement does
not address the diagnostic override. The goal of this scenario also names the
integrity of the torque feedback. CSR-BRK-03.1 is reported with the reason of
B2, as with v1. The rule that v2 and v3 share is the only change of v3, so this
one rule is enough to change the reason on CSR-BRK-02.1.

**Selection:** all versions find 8 of 8. By reason over all objects, v1 has 14
false positives, v3 65 and v2 84. v1 and v3 are not about equal, so the rule
selects **v1**. By the count of the evaluation alone, v3 would be first (4
against 14).

**What v1 leaves to reviewer B:** 14 findings from 9 texts, on CSR-OTA-02.2
(13) and CSR-OTA-02.1 (1). One text is the unchanged baseline: the clean OTA
case has the finding too. It therefore comes back in every OTA case whose
TS-OTA-02 is unchanged. In v1 dev and tune many OTA cases change TS-OTA-02, so
the rates above are too low for a set in which it is mostly unchanged.

## Decisions after the selection (author, 2026-12-28)

control is fixed at v1. Its bar is not reached: C8 is, "no false positive" is
not. Final settings: feasibility v3 with 4096; claim v2, rationale v1 and
control v1 with 8192.

**Fallback, set before any run of reviewer B:**
- The finding on the baseline text of CSR-OTA-02.2 (also in the clean case
  c-de5c78) is watched. The author states that TS-OTA-02 is unchanged in every
  OTA case of test, so it would come back in each of them. After the run of B,
  the report says whether B removes it.
- If B does not, control gets its fourth and last version, aimed at this text
  only (grounds: c-de5c78, an object of a dev scenario). It is compared with v1
  by the count by reason over all objects; the one with fewer false positives
  is taken. It must still find 8 of 8 C8 defects.

**Limitation:** the control prompt is very sensitive. One added rule changes
the judgment on unrelated objects: v3 adds one sentence group and gets a wrong
reason on CSR-BRK-02.1.
