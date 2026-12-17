# Reviewer A prompt v2

Date: 2026-12-17. Step 10, prompt v2.

| Version | File | SHA-256 |
|---|---|---|
| v1 | `src/tara_verification/review/llm/prompts/reviewer_a.system.txt` | `70e1b4e719862c3ae97ffb1416b54c8d73b439626392bfc0d90fea2989fcb20c` |
| v2 | `src/tara_verification/review/llm/prompts/reviewer_a.v2.system.txt` | `5f5f7b339defe3e76e753829f9dcb3e6f28d54105fde14380e6eae4bf44c40f6` |

Select a version with `python -m tara_verification.review.llm --prompt-version v2`.
v1 is the default and is unchanged.

The patterns and counts refer to the false positives of run t2 (reviewer A
v1 on v1 dev); see
[the t2 analysis](2026-12-17-gemma3-27b-v1-dev-t2-analysis.md). Each change
targets a class of error, not the wording of a single case.

## Changes from v1 to v2

| # | Section | Change | Pattern | t2 count |
|---|---|---|---|---|
| 1 | Defect categories, "infeasible" | Needing a precondition (physical access, an unlocked debug port, missing write protection) does not by itself make a step infeasible. If the access route, interface or vehicle state that the step depends on is explicitly excluded, report infeasible and quote the excluding text | P1, P1b | 30 + 1 |
| 2 | Defect categories, "unsupported" | Before reporting, search both documents for the fact, including true/false settings. If either document states it, do not report. If a document says the fact is not specified, quote that text | P7 | 5 |
| 3 | Defect categories, "contradiction" | Quote both sides; if only a single side can be quoted, do not report | P5, P6 | 9 + 2 |
| 4 | Not defects | Added from `docs/review-defect-types.md`: a precondition that the documents do not exclude; a value that agrees with the methodology, and a rating name that appears in the factor table; arithmetic that is correct after a re-check | P1, P3, P3b, P4 | 30 + 26 + 5 + 3 |
| 5 | Evidence, `relation` | The quote of an "absent" item is the missing ID itself, never null or empty, and "absent" is used only for IDs | invalid findings | 14 |
| 6 | Evidence, "unsupported" | The first evidence item quotes the TARA's assertion. A second item quotes "not specified" text if there is any. If neither document mentions the matter, the single TARA quote is the whole evidence, and the claim says so | invalid findings, P7 | (14), 5 |
| 7 | What to check (new) | Checklist by category, compressed from `docs/review-defect-types.md`, with no operator IDs, tiers, dataset coverage, or examples naming components, interfaces or ports of the dataset's systems | recall (all categories) | — |
| 8 | What to check (end) | Re-check a wrong ID, reference, score, sum or table lookup against the item definition or the methodology table; do not report it if the stated value is what the check gives | P3, P3b, P4 | 26 + 5 + 3 |

P2 (null open scenarios, 15 FPs in t2) needs no new text: v1 already lists
null risk values and unscored leaves as not defects, and v2 keeps that list
unchanged.

The counts overlap. P1 is addressed by changes 1 and 4, and P3, P3b and P4 by
changes 4 and 8. The 14 invalid findings were not counted as FPs in t2.

## Decisions

- The bullet "Known issues in the baseline TARA" of the defect-type list is
  left out. The reviewer is not told that a baseline exists. The bullet's
  codes and its example (the item definition version string) would point the
  model at a known issue. Findings on known issues are counted as
  `known_issue` by evaluation, not as FPs.
- No sentence tells the model that an automated check covers IDs, references
  and arithmetic. A v2 is reported as a complete stand-alone LLM reviewer. The
  rule/LLM split is made by filter F2 in the hybrid reviewer, not in the
  prompt. Only the re-check instruction (change 8) is kept.
- The example of the I4 entry in the defect-type list is the defect of a dev
  case, so it is not used. The I4 checklist entry is generic: "an attack step
  that needs an access route or a vehicle state that the documents rule out".
- "absent" stays limited to IDs, as ADR 0001 defines it. An unsupported
  finding on a matter that neither document mentions is still valid under
  the contract: a finding needs at least one evidence item, and a "quote" item
  of the TARA's assertion is one.
- `tests/test_prompt_no_leak.py` checks v2 like v1. It looks for operator
  codes, label words, count hints, test-only scenario IDs, and the values and
  paths of v0. A manual search also found no names from the dataset's systems.

## Context budget (CLAUDE.md 4.3)

| Item | Value |
|---|---|
| Largest `prompt_tokens` in t2 | 22,563 (c-f5314d) |
| System prompt, characters | v1 6,433; v2 10,423; difference 3,990 |
| Added tokens (characters / 3) | +1,330 |
| Estimate for v2 | 23,893 |
| Limit (32,768 context − 4,096 output) | 28,672 |
| Margin | 4,779 |

The reviewer's own pre-request check (characters / 3.5) gives 25,409 for the
largest case, also below the limit.
