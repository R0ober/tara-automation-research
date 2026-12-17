# Analysis of run gemma3-27b-v1-dev-t2 (reviewer A v1, dataset v1, dev)

Date: 2026-12-17. Step 10, part 1 (false positives and false negatives of t2).

## Inputs

| Item | Value |
|---|---|
| Run | `verification/runs/minerva/gemma3-27b-v1-dev-t2/output/runs/gemma3-27b-v1-dev-t2` (not in git) |
| Reviewer | `llm_a`, prompt `reviewer_a.system.txt` v1, SHA-256 `70e1b4e7…fcb20c` |
| Model | `gemma-3-27b-it` Q4_K_M via llama.cpp, temperature 0 |
| Labels | frozen dataset v1 (`e593d2b`), `verification/datasets/v1/labels` |
| Evaluation | `python -m tara_verification.evaluation --labels verification/datasets/v1/labels --run <run> --out <t2>/eval-frozen` |

t2 was first evaluated against the pre-freeze labels. Re-evaluated against
the frozen labels, the numbers are unchanged.

| View | TP | FP | FN | Precision (95% CI) | Recall (95% CI) |
|---|---|---|---|---|---|
| main | 3 | 96 | 45 | 0.030 [0.010, 0.085] | 0.062 [0.021, 0.168] |
| field_level | 1 | 102 | 47 | 0.010 [0.002, 0.053] | 0.021 [0.004, 0.109] |
| differential | 2 | 51 | 46 | 0.038 [0.010, 0.128] | 0.042 [0.011, 0.140] |
| location only | 8 | 85 | 40 | 0.086 | 0.167 |

Recall by tier (main view): M 2/39, L 1/9.

The 132 valid findings break down as 3 TP, 96 FP, 29 known issues and 4
duplicates. All 29 known issues are B9: `tara_metadata.item_definition_version`
is 1.1.0, while the item definition is 1.1.1. 14 more findings were dropped as
invalid; see below.

For comparison, the rule reviewer on the same split (`runs/rules-v1-dev`)
scores 39 / 0 / 9, with M recall 39/39 and L recall 0/9.

## True positives

| Case | Label (operator, tier, location) | Finding (category, field, claim) | field_level | differential |
|---|---|---|---|---|
| c-f5314d | I4, L, `AT-BRK-01-B4` `technical_detail` | infeasible, `technical_detail`: the step reaches the BPSU SWD header through the OBD-II connector, which the item definition rules out | TP | TP |
| c-4ca6e2 | I1, M, `AT-BRK-01-B3` `target_interface` | infeasible, `technical_detail`: calibration storage "is not write-protected" but the specification says calibration writes "are not established" | FP | baseline_persistent |
| c-61eb0a | C1b, M, `AT-BRK-01-B3` `target_interface` | contradiction, `attack_potential.elapsed_time.label`: the label "is not defined in the methodology" (it is) | FP | TP |

Only c-f5314d is a real detection. The other two are location coincidences:
the finding has the label's category and node, but it is about another field
and its claim does not describe the injected defect. Both drop out in the
field-level view.
- c-4ca6e2: the same claim about the same node also occurs on the clean case,
  so the differential view counts it as baseline-persistent.
- c-61eb0a: the claim is false, because `<=1w` is a key of the elapsed-time
  table. The same false claim appears for all five factors of that node: the
  other four are counted as duplicates, and five more copies on c-4ca6e2 are
  counted as FPs.

## False positives by pattern

The 96 FPs fall into nine patterns. A throwaway script grouped them by
location, category and claim keywords, and every group was checked by hand
against the claims and evidence.

| # | Pattern | FP | Category | Cases | Clean/benign | Example cases |
|---|---|---|---|---|---|---|
| P1 | A precondition (physical access, unlocked debug header) read as a ruling-out: "the step needs physical access, but the item definition says the debug header is unlocked" | 30 | infeasible | 30 | 2 | c-22c335 (clean), c-d4ee3a (benign), c-027220, c-8aa503 |
| P1b | Same node, calibration EEPROM "not write-protected" read as infeasible | 1 | infeasible | 1 | 0 | c-61eb0a |
| P2 | `null` open scenario: `AT-BRK-04-ROOT.aggregated_attack_potential_score` is null "without justification" | 15 | unsupported | 15 | 1 | c-d4ee3a (benign), c-066e6a, c-b311f3 |
| P3 | Methodology "0 for 0": the table defines X for a label, and the node assigns X, reported as a contradiction located on `tara_metadata.methodology.attack_potential_parameters.*` | 26 | contradiction | 10 | 1 | c-de5c78 (clean), c-3fe6e6, c-ac6ea3, c-47b56a |
| P3b | A factor label "not defined in the methodology", although the table defines it | 5 | contradiction | 1 | 0 | c-4ca6e2 |
| P4 | Invented arithmetic: "the aggregate is 7, but the sum is 7" | 3 | contradiction | 3 | 1 | c-de5c78 (clean), c-1994f0, c-af743f |
| P5 | OTA misreading on TS-OTA-01/02: the TARA and the specification both say that the TCU forwards the image unchecked, and the model reports this agreement as infeasible. The EBCM format/range check is read as sender authentication | 9 | infeasible | 7 | 1 | c-de5c78 (clean), c-1e9156, c-7ac88a, c-34bf05 |
| P6 | Invented exclusion: "modeling assumptions exclude time" | 2 | contradiction | 2 | 0 | c-4e135d, c-7b5ac5 |
| P7 | Unsupported on `technical_detail`: a TARA sentence about an item property is called unsupported, although the item definition records the property (passkey, `security_access_required: false`, `rollback_protection_enabled: false`) or the sentence only says that a fact is not established | 5 | unsupported | 5 | 0 | c-039198, c-07c8fa, c-8aa503, c-9f43ef, c-df9ff6 |

Of the 96 FPs, 6 fall on the clean case c-22c335 / c-de5c78 or the benign
case c-d4ee3a.

Observations:
- P1, P3 and P2 make up 71 of the 96 FPs. Each repeats almost verbatim on
  every case of the same system, because the cases are near-identical copies
  of one baseline and decoding is deterministic.
- P3, P3b and P4 are claims about numbers that the program can check exactly.
- P2 locates on a field whose value is `null`; the v1 prompt already lists
  this as not a defect, but the model reports it anyway.
- P1, P1b, P5, P6 and P7 are text-reading errors. No program check catches
  them without reading the text. They are the target of prompt v2 and of
  reviewer B.

## False negatives

45 of 48 defects are missed (main view).

| Group | Missed / total |
|---|---|
| Tier L | 8/9 |
| Tier M | 37/39 |
| contradiction | 25/26 |
| infeasible | 7/9 |
| unsupported | 13/13 |
| single cases | 34/36 |
| triple cases | 11/12 |

By operator (missed / total): C1a 6/6, C1b 7/8, C2 3/3, C3 2/2, C4 2/2, C5 2/2,
C7 1/1, C8 2/2, I1 3/4, I2 1/1, I3 1/1, I4 2/3, U1 7/7, U3 1/1, U6 5/5.

The L-tier defects of dev:

| Case | Operator | Location | Result |
|---|---|---|---|
| c-f5314d | I4 | `AT-BRK-01-B4` `technical_detail` | detected |
| c-066e6a | C7 | `AT-BRK-01-B3` `attack_potential.specialist_expertise.label` | location only (a P1 finding on the same node) |
| c-07c8fa | I4 | `AT-BRK-04-B3` `technical_detail` | missed |
| c-34bf05 | I4 | `AT-OTA-02-B3` `technical_detail` | missed |
| c-1e9156 | I2 | `AT-OTA-02-B3` `technical_detail` | missed |
| c-4e135d | I3 | `AT-BRK-04-B2` `technical_detail` | missed |
| c-57baa8 | C8 | `CSR-BRK-01.2` `description` | missed |
| c-8abcc3 | C8 | `CSR-BRK-04.2` `description` | missed |
| c-a759a0 | U3 | `AT-BRK-04-B1` `technical_detail` | missed |

The M-tier misses matter less, because the rule reviewer finds all 39. With
only 9 L defects, an L recall difference of one defect is 11 percentage
points, and the Wilson interval for 1/9 is [0.020, 0.435].

## Location-only hits with the wrong category

Location-only matching finds 8 defects; 3 are the main-view TPs above. The
other 5 are hit only by a P1 finding (infeasible, `AT-BRK-01-B3`
`technical_detail`) that sits on the node where the defect was injected:

| Case | Label (operator, tier, category, field) | Finding |
|---|---|---|
| c-004d68 | C3, M, contradiction, `attack_potential.knowledge_of_item.score` | P1, infeasible, `technical_detail` |
| c-039198 | U1, M, unsupported, `scoring_basis` | P1, infeasible, `technical_detail` |
| c-066e6a | C7, L, contradiction, `attack_potential.specialist_expertise.label` | P1, infeasible, `technical_detail` |
| c-dc5510 | C1b, M, contradiction, `target_component` | P1, infeasible, `technical_detail` |
| c-eb61ae | C3, M, contradiction, `attack_potential.equipment.score` | P1, infeasible, `technical_detail` |

None of them is a detection with the wrong category. They are all the same
baseline false positive, and it lands on `AT-BRK-01-B3` because many
operators edit that node.

## Dropped (invalid) findings

All 14 dropped findings fail one check: "absent evidence needs the missing ID
as quote". Each has an evidence item with `relation: "absent"` and
`quote: null`.

| Object | Category | Dropped | Content |
|---|---|---|---|
| `AT-BRK-04-ROOT` | unsupported | 10 | P2: null aggregate score "without justification" |
| `AT-OTA-03-B1` | unsupported | 3 | P3-like: a factor label "not supported" by the item definition |
| `TS-OTA-03` | unsupported | 1 | same as above, located on the scenario |

All 14 would be FPs if they were valid. The model uses `absent` to mean "the
documents say nothing", not "this ID does not exist".

## Post-filters on t2

`review/llm/postfilter.py`, filter version 1, code `8c2acba`. Source: run t2.
Output: `verification/runs/postfilter/<run_id>` (not in git). Rules: see the
module docstring and the README section "Post-filter". In short:
- F1: the location's value is null.
- F2: a contradiction on a field the rule reviewer checks in full, with no
  free-text evidence.
- F3a: a contradiction on a factor table entry, label or score, with no
  free-text evidence, where the TARA follows the table.

| Run ID | Filters | TP / FP / FN | Precision (95% CI) | Recall (95% CI) | M recall | L recall | FP on clean/benign | TPs lost |
|---|---|---|---|---|---|---|---|---|
| gemma3-27b-v1-dev-t2 | none | 3 / 96 / 45 | 0.030 [0.010, 0.085] | 0.062 [0.022, 0.168] | 2/39 | 1/9 | 6 | — |
| gemma3-27b-v1-dev-t2-f1 | F1 | 3 / 81 / 45 | 0.036 [0.012, 0.100] | 0.062 [0.022, 0.168] | 2/39 | 1/9 | 5 | none |
| gemma3-27b-v1-dev-t2-f2 | F2 | 3 / 93 / 45 | 0.031 [0.011, 0.088] | 0.062 [0.022, 0.168] | 2/39 | 1/9 | 5 | none |
| gemma3-27b-v1-dev-t2-f3a | F3a | 2 / 65 / 46 | 0.030 [0.008, 0.103] | 0.042 [0.012, 0.140] | 1/39 | 1/9 | 5 | c-61eb0a |
| gemma3-27b-v1-dev-t2-f13a | F1, F3a | 2 / 50 / 46 | 0.038 [0.011, 0.130] | 0.042 [0.012, 0.140] | 1/39 | 1/9 | 4 | c-61eb0a |
| gemma3-27b-v1-dev-t2-f123a | F1, F2, F3a | 2 / 47 / 46 | 0.041 [0.011, 0.137] | 0.042 [0.012, 0.140] | 1/39 | 1/9 | 3 | c-61eb0a |

What each filter drops:
- F1: 15 findings, all P2 FPs.
- F2: 3 findings, all P4 FPs ("7 != 7").
- F3a: 36 findings: 26 P3 FPs, the 5 P3b FPs on c-4ca6e2, and the 5 P3b
  findings on c-61eb0a. Of the c-61eb0a findings, one is the main-view TP
  and four are its duplicates.
- No finding matches more than one rule.

The L-tier TP c-f5314d is kept in every configuration, and so is the
coincidental TP c-4ca6e2. The coincidental TP c-61eb0a is dropped by F3a. Its
claim, that `<=1w` is not in the elapsed-time table, is false, so dropping it
is correct for the rule. In the field-level view c-61eb0a was never a TP: the
field-level TP count stays at 1 (c-f5314d) in every configuration.

F2 is limited to contradictions. A first draft applied it to every category.
On t2 the limit removes 15 fewer FPs: the 15 P2 findings, which are
`unsupported` and which F1 removes anyway. The limit protects two kinds of
defect:
- test-only U2 defects (unsupported, often on `risk_determination` or
  `aggregated_*`, with absent evidence);
- I2 and I4 defects (infeasible), which can sit on `target_interface` or
  `target_component`, where the rule reviewer checks only I1.

All 47 FPs left after F1 + F2 + F3a are text-reading errors (P1, P1b, P5, P6,
P7). No program check can remove them, so they are the target of prompt v2
and reviewer B.

Note on the design of F1: while drafting it, the author checked the dev
labels and found that no label location in dev holds a null value. The
independent ground for F1 is the prompt, which says that a value left null on
purpose is not a defect. ADR 0004 will record this.

## Hybrid H1 on t2 (rules + t2 through F1 + F3a, F2 in H1)

`review/hybrid.py`, code `2085584`. Inputs:
- the rule run `rules-v1-dev`;
- the LLM run `gemma3-27b-v1-dev-t2-f13a` (prompt v1, no reviewer B).

This is the shape of the "H1 without B" ablation on t2. It is not H1 with A
v2 + B.

Output: `verification/runs/hybrid/gemma3-27b-v1-dev-t2-f13a-h1` (not in git).

| Step | Findings |
|---|---|
| Rule findings | 39 |
| LLM findings in (after F1 + F3a) | 81 |
| Dropped by F2 | 3 (the P4 "7 != 7" findings on TS-OTA-03) |
| Duplicates of a rule finding, key with field | 0 |
| Duplicates of a rule finding, key without field (for comparison) | 1 (c-4ca6e2) |
| LLM findings kept | 78 |
| H1 findings | 117 |

| View | TP / FP / FN |
|---|---|
| main | 40 / 47 / 8 |
| field_level | 40 / 48 / 8 |
| differential | 40 / 12 / 8 |

Main view:
- Precision is 0.460 [0.359, 0.564] and recall 0.833 [0.704, 0.913].
- M recall is 39/39 and L recall 1/9.
- 3 FPs fall on the clean or benign cases.

By source:
- The rules give 39 TP.
- The LLM side gives:
  - 1 TP, the L-tier c-f5314d;
  - 1 duplicate, the c-4ca6e2 coincidence. It stays in H1 because its field
    (`technical_detail`) differs from the rule finding's field
    (`target_interface`), and evaluation counts it as a duplicate, not as an
    FP;
  - 29 known issues (B9);
  - 47 FP, all text-reading errors.

Every FP of H1 comes from the LLM side.
