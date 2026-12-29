# Final report: review of TARAs by rules and language models

Date: 2026-12-29. It brings together the records of the
improvement phase and of the test run; where a number differs, the linked record
counts. Brackets are Wilson 95% intervals. **"Evaluation"** is the automatic count and
is final. **"By reason"** is the count after the blind reading, which was judged by
the author with the help of Claude.

## 1. Summary

**Question.** A TARA (threat analysis and risk assessment, ISO/SAE 21434) can hold
defects that break a fixed rule, such as a wrong sum (M tier), and defects that show
only when its text is compared with the item definition and the functional specification
(L tier). Can a reviewer built from rules and local language models find L-tier
defects with few false positives, and what does it need for that?

**Method.** Defects with known labels are put into two baseline TARAs. Three
configurations are compared, each run once on a test split that was not used for
tuning:

- **T1:** rules alone.
- **T2:** rules and Gemma 3 27B, which reviews a whole TARA in one request and then
  checks its own findings.
- **T3:** rules and four checkers (Qwen3.6-35B-A3B with thinking) that each ask one
  question about one object; a second model (Qwen3.8-27B) checks their findings.

**Results on test** (74 cases, 15 L-tier and 73 M-tier defects):

| | T1 | T2 | T3 |
|---|---|---|---|
| L recall, evaluation | 0/15 [0.00, 0.20] | 0/15 [0.00, 0.20] | **10/15 = 0.67 [0.42, 0.85]** |
| L recall, by reason | 0/15 [0.00, 0.20] | 0/15 [0.00, 0.20] | **9/15 = 0.60 [0.36, 0.80]** |
| M recall | 73/73 [0.95, 1.00] | 73/73 [0.95, 1.00] | 73/73 [0.95, 1.00] |
| False positives per case, evaluation | 0 | 0.405 | **0** |
| False positives per case, by reason | 0 | 0.392 | **0** |

**Conclusions.**

1. The rules find every M-tier defect of the test split and no L-tier defect.
2. On test the whole-TARA review with Gemma adds false positives and no L-tier defect.
3. The decomposed review finds more than half of the L-tier defects, with no false
   positive on test. It reaches all three criteria that were fixed before the run. With
   15 defects the estimate is uncertain: by reason, the lower end of the interval is
   0.36, below the criterion of 0.40.
4. On v1 dev and tune, the change of the model, the decomposition and the prompt tuning
   each contribute. Decomposition alone gives many false positives and is usable only
   with tuned prompts.
5. These are results on unseen defects in seen documents, in two synthetic systems.
   They do not show how the reviewer works on another system.

## 2. Method

### 2.1 Data

Both baselines are synthetic: a brake-by-wire system (`bbw`) and an over-the-air update
and driver assistance system (`ota-adas`), with seven threat scenarios in total. A case
is a full TARA with one defect, three defects or none, the item definition and the
functional specification. Dev and test use different scenarios
([ADR 0002](../decisions/0002-dev-and-test-split.md)).

| Set | Cases | L-tier | M-tier | Use |
|---|---|---|---|---|
| v1 dev | 43 | 9 | 39 | tuning |
| dev-ext tune | 41 | 30 | 4 | tuning |
| dev-ext holdout | 30 | 19 | 4 | two looks at totals |
| **v1 test** | **74** | **15** | **73** | one run per configuration |

- **v1:** M-tier defects and C7 are made by code, I2 and I3 from templates, and the
  other L-tier defects from hand patches. Two annotator models labeled the L-tier
  cases except C7, and the author decided every case without agreement
  ([ADR 0003](../decisions/0003-l-tier-labels-and-cross-check.md)).
- **dev-ext:** new patches on the three dev scenarios, because v1 dev has only 9 L-tier
  defects. Tune and holdout are split by the fact or rule that a defect breaks. Each
  has 5 correct added steps as controls
  ([plan](2026-12-27-dev-ext-plan.md)). The author checked every patch; there was no
  cross-check by annotator models.

L-tier operators:

| Operator | Category | Defect |
|---|---|---|
| C7 | contradiction | a factor label differs from its `scoring_basis` |
| C8 | contradiction | a requirement does not address the threat |
| I2 | infeasible | a step uses a path that the item excludes |
| I3 | infeasible | an enabled protection stops the step |
| I4 | infeasible | the step violates another stated condition or behavior |
| U2, U3, U4, U5 | unsupported | a score, a property, an impact or a vulnerability claim has no basis in the documents |

### 2.2 Configurations

| | Composition | Models |
|---|---|---|
| T1 | rule reviewer | none |
| T2 | rules + (reviewer A v1 -> F1 + F3a -> B b2 -> F2) | Gemma 3 27B for A and B |
| T3 | rules + (four checkers -> overlap rule -> F1 + F3a -> B b3 -> F2) | Qwen3.6-35B-A3B (checkers), Qwen3.8-27B (B), both with thinking |

- The checkers are feasibility (I2, I3, I4), claim (U2, U3, U5), rationale (C7) and
  control (C8). A program picks each object and its context.
- The overlap rule keeps the infeasible finding if feasibility and claim report the
  same object and field.
- F1, F3a and F2 are filters without a model. B keeps or drops a finding, or changes its
  category.
- All models run as Q4_K_M on one L40S with greedy decoding.

Design and reasons: [ADR 0004](../decisions/0004-reviewer-b-and-hybrid.md) (T2) and
[ADR 0005](../decisions/0005-decomposed-reviewer.md) (T3). Hashes of all prompts, models
and code: [test configurations](test-configs.md).

### 2.3 Evaluation

- A finding is a true positive if its category and place match a label. Its reason is
  not checked ([ADR 0001](../decisions/0001-label-and-finding-contract.md)).
- Findings on known issues of the baselines are counted apart, neither as true nor as
  false positives. The upper bound of the false positives counts all of them.
- The configurations, the metrics and the criteria for T3 were fixed before the first
  run on test ([plan](2026-12-28-step11-test-plan.md)). Each configuration ran once, and
  all three were evaluated together. Nothing was changed afterwards.

### 2.4 Blind reading

Because the evaluation does not check reasons, all L-tier true positives, false
positives and known-issue findings of T2 and T3 on test and holdout were read: 175
findings, 55 distinct items ([record](2026-12-29-step11-blind-reading.md)).

1. A program wrote the items in random order, without configuration, model or run. The
   SHA-256 of the key was committed first.
2. A second program listed facts for each item, such as field values and the places of
   quotes. It makes no judgment.
3. **The author judged the items with the help of Claude.** By the statement of the
   author, Claude gave an analysis and a suggestion for each item without knowing its
   source, and the author checked them against the sheet and filled in the judgment.
   This is not an independent human check.
4. The SHA-256 of the judgments was committed before the key was opened.

By reason, a true positive with a wrong reason counts as missed, and a false positive
counts only if the problem it states does not exist.

## 3. Results

### 3.1 Test and holdout

| | T1 test | T2 test | T3 test | T1 holdout | T2 holdout | T3 holdout |
|---|---|---|---|---|---|---|
| Cases | 74 | 74 | 74 | 30 | 30 | 30 |
| TP / FP / FN, evaluation | 73 / 0 / 15 | 73 / 30 / 15 | 83 / 0 / 5 | 4 / 0 / 19 | 5 / 9 / 18 | 19 / 2 / 4 |
| TP / FP / FN, by reason | 73 / 0 / 15 | 73 / 29 / 15 | 82 / 0 / 6 | 4 / 0 / 19 | 4 / 9 / 19 | 19 / 1 / 4 |
| L recall, evaluation | 0/15 [0.00, 0.20] | 0/15 [0.00, 0.20] | 10/15 = 0.67 [0.42, 0.85] | 0/19 [0.00, 0.17] | 1/19 = 0.05 [0.01, 0.25] | 15/19 = 0.79 [0.57, 0.91] |
| **L recall, by reason** | 0/15 [0.00, 0.20] | 0/15 [0.00, 0.20] | **9/15 = 0.60 [0.36, 0.80]** | 0/19 [0.00, 0.17] | 0/19 [0.00, 0.17] | **15/19 = 0.79 [0.57, 0.91]** |
| M recall | 73/73 [0.95, 1.00] | 73/73 [0.95, 1.00] | 73/73 [0.95, 1.00] | 4/4 [0.51, 1.00] | 4/4 [0.51, 1.00] | 4/4 [0.51, 1.00] |
| FP per case, evaluation | 0 | 0.405 | 0 | 0 | 0.300 | 0.067 |
| **FP per case, by reason** | 0 | 0.392 | **0** | 0 | 0.300 | **0.033** |
| Known-issue findings | 0 | 39 | 35 | 0 | 13 | 21 |
| of these real false positives | - | 0 | 0 | - | 0 | 0 |
| FP per case, upper bound of the evaluation | 0 | 0.932 | 0.473 | 0 | 0.733 | 0.767 |
| Precision, evaluation | 1.000 | 0.709 | 1.000 | 1.000 | 0.357 | 0.905 |
| Precision, by reason | 1.000 | 0.716 | 1.000 | 1.000 | 0.308 | 0.950 |
| Correct added steps reported | none in the set | none in the set | none in the set | 0 of 5 | 0 of 5 | 0 of 5 |
| Model time | none | 65 min | 176 min | none | 26 min | 92 min |

- Every known-issue finding names the known issue, so the upper bounds do not apply.
- Without the clean cases, the precision of the evaluation on test is 1.000 (T1), 0.716
  (T2) and 1.000 (T3).
- The TP include the M-tier findings of the rules. They were not read.
- The holdout totals had been seen before the test run (look 2). They did not lead to
  a change of the configuration.

### 3.2 L recall by operator

T1 finds none of these defects. T2 finds one by the evaluation (U3, holdout), with a
wrong reason. T3:

| | C7 | C8 | I2 | I3 | I4 | U2 | U3 | U4 | U5 | All |
|---|---|---|---|---|---|---|---|---|---|---|
| Test, evaluation | 2/2 | 1/1 | 2/2 | 1/1 | 1/1 | 0/1 | 1/1 | 0/1 | 2/5 | 10/15 |
| Test, by reason | 2/2 | 1/1 | 2/2 | 1/1 | 1/1 | 0/1 | 1/1 | 0/1 | **1/5** | 9/15 |
| Holdout, evaluation and by reason | - | 4/4 | - | - | 6/7 | 0/2 | 4/4 | - | 1/2 | 15/19 |

- With 1 to 7 defects per operator, this shows a direction only.
- **All misses of T3 on test are of the category unsupported.** On holdout 3 of the 4
  are.
- By origin on test (ADR 0003 asks for this): made by code (C7) 2/2; templates (I2, I3)
  3/3; hand patches 5/10 [0.24, 0.76] by the evaluation and 4/10 [0.17, 0.69] by
  reason. All L-tier defects of holdout are hand patches.

### 3.3 v1 dev and tune, for reference

**These numbers have a tuning bias.** The prompts of T3 were written and selected on
these two sets, and the prompt of B in T2 was revised on v1 dev. They are not estimates
for new data. All are counts of the evaluation.

| | T1 v1 dev | T2 v1 dev | T3 v1 dev | T1 tune | T2 tune | T3 tune |
|---|---|---|---|---|---|---|
| TP / FP / FN | 39 / 0 / 9 | 40 / 20 / 8 | 48 / 0 / 0 | 4 / 0 / 30 | 4 / 11 / 30 | 33 / 0 / 1 |
| L recall | 0/9 | 1/9 [0.02, 0.44] | 9/9 [0.70, 1.00] | 0/30 | 0/30 [0.00, 0.11] | 29/30 [0.83, 0.99] |
| M recall | 39/39 | 39/39 | 39/39 | 4/4 | 4/4 | 4/4 |
| FP per case | 0 | 0.465 | 0 | 0 | 0.268 | 0 |

L recall of T3 falls from 97% on tune to 79% on holdout and 67% on test (60% by reason).

### 3.4 Ablation: model, decomposition, prompts

T3 differs from T2 in three things. The ablation separates them on v1 dev and tune (84
cases, 39 L-tier defects), before B, because B differs between the columns
([record](2026-12-28-ablation-model-decomposition-prompt.md)). "Qwen, whole TARA" is the
reviewer A of T2 with the model of the T3 checkers. "Checkers, first prompts" is T3 with
the first version of each prompt.

| Before B | T2 | Qwen, whole TARA | Checkers, first prompts | T3 |
|---|---|---|---|---|
| L recall | 2/39 = 0.05 [0.01, 0.17] | 16/39 = 0.41 [0.27, 0.57] | 32/39 = 0.82 [0.67, 0.91] | 38/39 = 0.97 [0.87, 1.00] |
| False positives | 100 | 15 | 321 | 19 |
| FP per case | 1.190 | 0.179 | 3.821 | 0.226 |

| Comparison | L-tier defects found | False positives | Mainly in |
|---|---|---|---|
| Other model, with thinking | 2 -> 16 | 100 -> 15 | C7 (1 to 6 of 6), C8 (0 to 4 of 8) |
| Decomposition | 16 -> 32 | 15 -> 321 | I4 (3 to 10 of 10), C8 (4 to 8 of 8), U3 (2 to 5 of 10) |
| Prompt tuning | 32 -> 38 | 321 -> 19 | U3 (5 to 10 of 10) |

After B, T3 keeps 38/39 with no false positive. The whole-TARA review with Qwen falls to
8/39 with 13 false positives after the B of T2.

- **The share of decomposition holds only for a thinking budget of 8192.** 54 of the 84
  whole-TARA answers used up the budget.
- The model and thinking were changed together and cannot be separated.
- The first prompts of the checkers already used some experience, so the share of
  decomposition may be too high. The share of tuning is biased upwards, because it is
  measured on the sets used for tuning.
- The ablation was not run on holdout or test.

## 4. Criteria

Fixed by the author on 2026-12-28, before the first run on test, for the counts of the
evaluation:

| Criterion for T3 on test | Evaluation | By reason |
|---|---|---|
| L recall at least 0.40 | 0.67 [0.42, 0.85], reached | 0.60 [0.36, 0.80], reached by the point estimate |
| At most 0.2 false positives per case | 0, reached | 0, reached |
| M recall not below T1 | 73/73 and 73/73, reached | not read |

**The criterion is a point estimate, and the interval tells more.** By the evaluation the
lower end, 0.42, is just above 0.40. By reason it is 0.36, **below** 0.40. After the
reading the data therefore do not rule out a true L recall under 40%.

**Sensitivity to the judgments.** The notes of the author mark some items as partly
right, disputed, or of another category or place. Claude assigned these marks from the
notes before the key was opened, and the author confirmed them afterwards. Each row
changes only what it names:

| Change | Set | Result |
|---|---|---|
| none | test | 9/15 = 0.60 [0.36, 0.80] |
| 022 (U5, partly and disputed) counts as wrong | test | 8/15 = 0.53 [0.30, 0.75] |
| 017 (C7, partly) and 022 count as wrong | test | 7/15 = 0.47 [0.25, 0.70] |
| none | holdout | 15/19 = 0.79 [0.57, 0.91] |
| 034 (U5, partly) counts as wrong | holdout | 14/19 = 0.74 [0.51, 0.88] |
| 003 (I4, right reason, other category) counts as found | holdout | 16/19 = 0.84 [0.62, 0.94] |
| 007 (disputed) is not a false positive | test, T2 | 28 = 0.378 per case |

The point estimate on test stays above 0.40 in every row. The lower end of the interval
is below 0.40 in every row for test.

## 5. Missed defects

Looked up after the key was opened: the lost I4 and the missed U2 defects, as planned.
The other misses of T3 (U4 and three U5 on test, one U5 on holdout) were not looked up.

| Case | Operator | What happened | Cause |
|---|---|---|---|
| c-aeecfb, holdout (item 003) | I4 | feasibility finds the defect with the right reason and category. B confirms it, but changes the category from infeasible to contradiction. The evaluation counts one false positive and one miss | B changes a right category |
| c-003ae0, test | U2 | The defect is in `risk_determination` of the scenario. No checker has a unit there | place not covered |
| c-151452, holdout | U2 | claim reports the step with the right reason, that no document says how the gateway behaves under load, next to a doubtful point on the access path. feasibility reports the same field, and the overlap rule removes the finding of claim. The finding that stays is the one real false positive of T3 on holdout (item 047) | overlap rule |
| c-369748, holdout | U2 | claim reads in `scoring_basis` that a workshop employee has the programming key, and takes it as an assumption about the attacker. No checker reports the step | judgment of the checker |

The finding of claim in c-151452 names the field `technical_detail`, and the label
`scoring_basis`. Whether it would have counted as a true positive was not tested.

**B's changes of category are not only harmful.** In the stored runs of T3 there are 8
(1 on v1 dev, 0 on tune, 3 on holdout, 4 on test), compared here with the labels:

| Change | Number | Agrees with the label |
|---|---|---|
| infeasible -> unsupported | 3 | 3: two U3 on holdout, one U5 on test (item 022) |
| infeasible -> contradiction | 4 | 1 (M tier). The other three are the I4 above and two I1, which the rules find |
| unsupported -> contradiction | 1 | 1 (M tier) |

Without the first kind, three L-tier true positives of T3 would be lost.

## 6. Limits

### 6.1 Limits of ADR 0005

All limits of [ADR 0005](../decisions/0005-decomposed-reviewer.md) apply.

Results:

- Tuning bias: the numbers of v1 dev and tune are not estimates for new data.
- No false positive on v1 dev and tune is optimistic, because the rules of b3 were written
  from the false positives of these sets.
- Small samples: one L-tier defect is about 5 percentage points on holdout, and about 7 on
  test. M recall on tune and holdout rests on 4 defects of one operator.
- Reasons on holdout were checked only in step 11.
- On v1 dev and tune, I2 and I3 rest on one defect each, and all 6 C7 defects are on one
  object. C7, I2 and I3 are not in holdout.

Data:

- A model wrote the patches. Claude wrote those of dev-ext, reworded 13 of holdout, and
  also wrote the checker prompts. One person checked the patches.
- Holdout and tune share their baselines and their kinds of mistakes.
- While look 2 was planned, Claude saw the overview of the holdout themes. The
  configuration was already fixed.
- Qwen2.5, an earlier model of the family of the T3 models, was an annotator in the
  cross-check of the L labels of v1.

Reviewer:

- U2 is weak: 1 of 5 over tune, holdout and test.
- One I4 defect is lost by a changed category (section 5).
- B is not stable: it judges the same known issue differently on two requirements, gives
  the same step text two categories, and once keeps a half wrong claim of a checker.
- A wrong quote of B removes a real defect (c-ac6ea3).
- The control prompt is sensitive: one added rule changed the judgment on other objects.
- A small change of the context can change a judgment, also with greedy decoding.
- The checkers and B are of one model family and can share errors.
- Cost: 2.5 to 3.5 times the model time of T2 on v1 dev, tune and holdout, and 2.7 times on
  test.
- Not covered: scenario-level text such as `risk_determination_rationale`, and a text that
  contradicts the documents without affecting how a step is carried out.

### 6.2 Limits of the test split

- **Unseen defects in seen documents.** Every dev case holds the unchanged text of the test
  scenarios (ADR 0002). During tuning, false positives on this text were counted and used
  to select a version of the control prompt. That T3 has no false positive on test is not
  an independent result.
- Test has no correct added step, so false positives on correct changes are measured on
  holdout only (0 of 5).
- Both systems are synthetic, and the L labels have one human annotator who is not a TARA
  expert.
- The intervals assume independent cases. The cases are near copies of two baselines, so
  the intervals are too narrow.
- On test, 21 of 45 requests of feasibility and 26 of 46 of B used up the thinking budget.
  The effect is not known.

### 6.3 Limits of the blind reading

- **The judgments were made by the author with the help of Claude**, not by an independent
  person. Claude also wrote the checker prompts and drafted the patches, so it helped to
  judge a system that it had helped to build. How often the author departed from its
  suggestions is not recorded.
- **The style of a claim may show its source**, because T2 and T3 use different models.
- **The author had seen the totals per configuration before the reading.** T3 has no false
  positive on test, and T2 has almost no L-tier true positive, so the type of an item alone
  suggests its source. The reading is blind mainly for the known-issue findings.
- One person judged, so there is no measure of agreement.
- The reading covers only what was reported. M-tier true positives and second findings on
  a found defect were not read.
- Holdout is no longer held out.

## 7. Future work

Any further tuning needs new held-out data. Both holdout and test have been read.

1. **Changes of category by B.** One option is that B never changes a category. By section
   5 this would have saved one L-tier defect and lost three. The better candidate is to ask
   for stronger evidence for infeasible -> contradiction only, for example a quote showing
   that the step can still be carried out. This rests on 8 changes and needs a test on new
   data.
2. **Cost of the overlap rule.** On v1 dev and tune, keeping the infeasible finding was the
   best of the options tested. It removes a right finding if feasibility is wrong about
   the same field (c-151452). Giving both findings to B cost 12 more requests and one false
   positive on tune. A narrower rule could drop the finding of claim only if both state the
   same problem.
3. **Scenario-level fields.** The units could include `risk_determination`, the impact
   ratings with their justifications, and the summary. The U2 of c-003ae0 and the U4 of
   test are in such fields, so no checker of T3 could report them there.
4. **U2.** A score without a basis is found in 1 of 5 cases. claim needs a clearer boundary
   between an assumption about the attacker, which is allowed, and a fact about the item
   or its surroundings that the score depends on. A separate checker for `scoring_basis`
   is an alternative.
5. **Whole-TARA review with a larger thinking budget.** The ablation stopped 54 of 84
   answers at 8192 tokens. A run with a larger budget, and with a prompt tuned for Qwen,
   would show how much of the gain really comes from decomposition.
6. **Another system and other judges.** A TARA of a third system would test the reviewer on
   unseen documents. A reading by a second person without help from a model would test the
   judgments of section 2.4.

## Records

- [Results on test](2026-12-29-step11-results.md),
  [blind reading](2026-12-29-step11-blind-reading.md),
  [plan](2026-12-28-step11-test-plan.md), [configurations](test-configs.md)
- [Holdout look 2](2026-12-28-holdout-look-2-plan.md),
  [ablation](2026-12-28-ablation-model-decomposition-prompt.md),
  [overlap rule and B](2026-12-28-reviewer-b3-and-overlap.md)
- [Dev summary of step 10](2026-12-26-dev-summary.md)
