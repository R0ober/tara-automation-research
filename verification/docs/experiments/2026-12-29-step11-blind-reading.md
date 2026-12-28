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

## Limits

- The totals per configuration were known to the author before the reading. They
  allow a guess at the source of an item from its type, so the reading is blind
  mainly for the known-issue findings.
- The style of a claim may show which model wrote it.
- The sheet says for each quote where it is in the documents, by one search for all
  items. It does not show the evidence check of the runs, which differs between
  the configurations.
- One person judges.

## Result

Open until all judgments are final.
