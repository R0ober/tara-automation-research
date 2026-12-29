# Step 11: blind reading of the findings

Set up on 2026-12-29, after the evaluation of all three configurations
([results](2026-12-29-step11-results.md)). It serves the report only; the numbers of
the evaluation stay as they are. Rules: [plan](2026-12-28-step11-test-plan.md),
section "Reading the findings after the test run".

## Hashes, committed before the first judgment

| File (local, `verification/runs/blind-step11/`, not committed) | SHA-256 |
|---|---|
| `key.json` | `1557d8d8288b300bc66fd9b571b1f1f96323d23b0e0a0d072d1f317d6c4dd0f0` |
| `sheet.md` | `ce8ee400b3d50ac80d55a1dd2b430a8d3925f092816a5e04a98cd88e59001420` |

Written by `experiments/blind/sheet.py` at commit `60d6a19`. The key also holds the
seed of the order. Claude printed totals only and has opened neither file.

## Items

All L-tier true positives, false positives and known-issue findings of T2 and T3 on
test and holdout: 175 findings, 55 distinct items. Two findings are the same item
if type, place, category, claim, evidence, object text and documents are equal.

| Type | Items | Judgment |
|---|---|---|
| True positive | 26 | reason right / reason wrong |
| False positive | 19 | real false positive / not |
| Known issue | 10 | real false positive / not |

- A known-issue finding is a real false positive if its reason is not that issue.
- An item is counted once per case in which its finding occurs.
- Second findings on a defect that is already found (`duplicate`) are not in the
  sheet; the evaluation counts them neither as true nor as false positives.

## Aid for the reading: facts only

During the blind reading the author uses a helper script that lists facts only,
`experiments/blind/facts.py`. The script makes no judgment (how the judgments were
made: see "Judgments"). It writes `facts.md` (local, not committed) with one
section for each of the 55 items:

1. the values of the TARA and item definition fields that the finding names;
2. if attack potential or a methodology table is concerned, label and score of every
   factor of every node in the scenario next to the score of the table, with the
   rows that differ marked;
3. the places in the item definition and the specification of the IDs, numbers, CVE
   numbers, versions and quoted phrases of the claim, or "not found";
4. for true positives, the quotes of the label with their context;
5. the quotes of the finding with their context.

- It reads `sheet.md`, `documents/` and the TARA files that the sheet names. It does
  not read `key.json` or `judgments.csv`, and it writes no source, model or run.
- The same lookups run for every item. Claude checked the format on v1 dev cases and
  has not opened `facts.md`; only the number of sections (55) and totals were read.
- The words are taken from the claim by patterns, so some can be missing. "Not found"
  means that this spelling does not occur, not that the documents say nothing.

## Limits

- The totals per configuration were known to the author before the reading. They
  allow a guess at the source of an item from its type, so the reading is blind
  mainly for the known-issue findings.
- The style of a claim may show which model wrote it.
- The sheet says for each quote where it is in the documents, by one search for all
  items. It does not show the evidence check of the runs, which differs between
  the configurations.
- One person judges, with the help of Claude, and Claude also wrote the prompts and
  the code of the reviewers. This is not an independent human check.

## Judgments

**Judged by the author with the help of Claude** (statement of the author,
2026-12-29): Claude gave an analysis and a suggestion for each item, and the author
checked them against the sheet and filled in the judgment. Claude did not know the
sources of the items.

All 55 items are judged (`sheet.py check`: 55 judged, no problem). Committed before
the key was opened:

| File (local, not committed) | SHA-256 |
|---|---|
| `judgments.csv` | `e848ab083960afb3245fc33f5183f31b6065cc7f4c9561dd520e210f03e06317` |

| Type | Items | Judgment |
|---|---|---|
| True positive | 26 | 24 reason right, 2 reason wrong (029, 050) |
| False positive | 19 | 17 real, 2 not (001, 003) |
| Known issue | 10 | 0 real, 10 not |

Criteria of the author:

- True positive: right if the core reason is right; an error next to it is noted
  as "partly".
- False positive: real if the problem it states does not exist. If the problem
  exists, but with another category or missing in the label, it is not real, with a note.
- Known issue: a real false positive if the reason is not that issue.

The notes do not use the words "partly", "other category" and "unsure" themselves.
Claude assigned them by the content of the notes, before the key was opened. The author
confirmed all of them on 2026-12-29, after it was opened:

| Mark | Items |
|---|---|
| Partly: right core reason with an error or a weak part | 017, 022, 034 |
| Problem exists, other category or place than the label | 001 (place), 003 (category) |
| Unsure ("disputed" in the note) | 007, 022 |

## Result

The key was opened on 2026-12-29 after commit `7c883bf`; its SHA-256 is the one
above. Counted by `experiments/blind/tally.py`, which evaluates the four runs again
and gives each finding the judgment of its item. **The numbers of the evaluation do
not change**; those by reason stand next to them.

- A true positive with a wrong reason counts as missed.
- A false positive judged "not" is taken out of the false positives. It does not
  become a true positive.

### By reason

| | T2 test | T3 test | T2 holdout | T3 holdout |
|---|---|---|---|---|
| Cases | 74 | 74 | 30 | 30 |
| L recall, evaluation | 0/15 | 10/15 = 0.67 [0.42, 0.85] | 1/19 = 0.05 [0.01, 0.25] | 15/19 = 0.79 [0.57, 0.91] |
| **L recall, by reason** | **0/15 [0.00, 0.20]** | **9/15 = 0.60 [0.36, 0.80]** | **0/19 [0.00, 0.17]** | **15/19 = 0.79 [0.57, 0.91]** |
| FP per case, evaluation | 30 = 0.405 | 0 | 9 = 0.300 | 2 = 0.067 |
| **FP per case, by reason** | **29 = 0.392** | **0** | **9 = 0.300** | **1 = 0.033** |
| Known-issue findings, real false positives | 0 of 39 | 0 of 35 | 0 of 13 | 0 of 21 |
| TP / FP by reason | 73 / 29 | 82 / 0 | 4 / 9 | 19 / 1 |

Brackets are Wilson 95% intervals. The TP include the M-tier findings of the rules, which
were not read.

L recall by reason differs by operator in two places only: U5 of T3 on test is 1/5
(evaluation 2/5, item 029), and U3 of T2 on holdout is 0/4 (evaluation 1/4, item 050).

- **T3 stays above the lines for the L recall (40%) and the false positives (0.2 per
  case) by reason as well.** The lower end of the interval on test, 0.36, is below 40%.
- **T2 finds no L-tier defect for the right reason**, on test or on holdout.
- **Every known-issue finding names the known issue.** The upper bounds of the
  evaluation (T3: 0.473 on test, 0.767 on holdout) therefore do not apply: the rates
  by reason are 0 and 0.033.

### Marked items

| Item | Source | Judgment | Note |
|---|---|---|---|
| 017, partly | T3 test, C7 | reason right | Main reason right; "contradicts the methodology table" is wrong |
| 022, partly and unsure | T3 test, U5 | reason right | dnsmasq serves DHCP/DNS only is right; "no file system access" is not in the documents |
| 034, partly | T3 holdout, U5 | reason right | The trigger condition has no basis; that the CVE is not in the documents is no defect by itself |
| 003, other category | T3 holdout, I4 | not a false positive | Place and reason of the label, reported as contradiction instead of infeasible |
| 001, other place | T2 test, M tier | not a false positive | Label Layman with score 3 is a real contradiction, but the finding points to `tara_metadata` |
| 007, unsure | T2 test, U5 | real false positive | Points to the sentence with the defect; the reason does not hold |

If these items are counted the other way:

| Change | Effect |
|---|---|
| 022 is wrong | T3 test 8/15 = 0.53 [0.30, 0.75] |
| 017 and 022 are wrong | T3 test 7/15 = 0.47 [0.25, 0.70] |
| 034 is wrong | T3 holdout 14/19 = 0.74 [0.51, 0.88] |
| 003 counts as found | T3 holdout 16/19 = 0.84 [0.62, 0.94] |
| 007 is not a false positive | T2 test 28 = 0.378 per case |

T3 stays at or above 40% on test in every one of these cases.

### The lost I4 and the missed U2

Looked up by Claude after the key was opened.

- **I4, c-aeecfb (holdout), item 003:** found with the right reason, lost by the
  category. feasibility reports infeasible; B confirms the defect and changes the
  category to contradiction. The evaluation then counts one false positive and one
  missed defect. The assumption in ADR 0005 that B is the cause is right.
- **U2, c-003ae0 (test):** the defect is in `risk_determination` of the scenario. The
  units of the four checkers do not cover this place, so it could not be found. This
  limit was known (ADR 0005, "Not covered").
- **U2, c-151452 (holdout):** claim finds the place and the right reason (no document
  says how the gateway behaves under load), next to a doubtful point on the access
  path, in the field `technical_detail`. The overlap rule "keep infeasible" removes
  this finding in favor of one of feasibility on the same step. B keeps that one. It
  is item 047, the one real false positive of T3 on holdout. Whether the finding of
  claim would have counted as a true positive with its field was not tested.
- **U2, c-369748 (holdout):** no checker reports it. claim reads the sentence in
  `scoring_basis` that a workshop employee has the programming key, but takes it as an
  assumption about the attacker and not as a fact about the item.

The three U2 defects are thus missed for three different reasons: place not covered,
overlap rule, judgment of the checker.

Holdout is no longer held out after this reading. Any later work needs new data.
