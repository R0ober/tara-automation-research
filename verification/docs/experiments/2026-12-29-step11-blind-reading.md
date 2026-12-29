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
Claude assigned them by the content of the notes, before the key was opened:

| Mark | Items |
|---|---|
| Partly: right core reason with an error or a weak part | 017, 022, 034 |
| Problem exists, other category or place than the label | 001 (place), 003 (category) |
| Unsure ("disputed" in the note) | 007, 022 |

## Result

Open until the key is opened.
