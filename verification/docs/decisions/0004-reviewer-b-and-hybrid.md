# 0004: Post-filters, reviewer B and the hybrid reviewer H1

Status: Accepted

## The problem

On dev, the rule reviewer finds all 39 M-tier defects with no false positive,
and none of the 9 L-tier defects. LLM reviewer A (Gemma 3 27B, prompt v1)
finds one L-tier defect among 96 false positives. The project needs a
reviewer that keeps what the rules find, adds what only reading the text can
find, and does not bury it in false positives.

## Options considered

- Use the rule reviewer alone.
- Improve the prompt of reviewer A (prompt v2).
- Remove false positives with rules that a program can decide (post-filters).
- Check each finding of A with a second model call (reviewer B).
- Give A the rule findings as input (H2).
- **Combine them: rules, plus A with post-filters and reviewer B (H1).**

## Rationale

- The rules alone cannot see an L-tier defect. They stay as the baseline that
  every other configuration is compared with.
- Prompt v2 of A made the results worse (below), so A stays on prompt v1.
- A program can decide part of A's false positives, for example a claim that
  a score differs from the factor table. That needs no model.
- The rest are errors of reading, which only a second reading can catch.
- H2 would need a new prompt and makes A's input depend on another reviewer.
  With 9 L-tier defects in dev, it could not be shown to be better than H1.

## Decisions

### Post-filters (`review/llm/postfilter.py`, filter version 1)

| Filter | Drops a finding if | Applied |
|---|---|---|
| F1 null | its location holds only null values in the TARA; any category | after A |
| F2 mechanical | it is a `contradiction` on a field that the rule reviewer checks in full, and it cites no free text | in H1, after B |
| F3a factor table | it is a `contradiction` on a factor's table entry, label or score, it cites no free text, and every node checked uses the table's score for its label | after A |

The exact definitions, with the field list and what counts as free text, are
in the module docstring. The filters read only the TARA and the item
definition.

- **F1.** The authors of a TARA leave a value null on purpose when the
  evidence is insufficient, and the prompt of A says that this is not a
  defect. While drafting F1, the author checked the dev labels and saw that
  no dev defect is located on a null value. F1 is therefore not independent
  of the dev labels. Its ground is the prompt, not that check. A defect
  located on a null value would be lost.
- **F2 is limited to `contradiction`.** The first draft covered every
  category. The rules check a reference or a score for consistency, not
  whether a step is possible or a value is justified. An `infeasible` finding
  on `target_interface`, or an `unsupported` finding on a risk value, can
  report an L-tier defect that no rule sees. The limit also protects defect
  kinds that occur only in test.
- **F2 runs only in H1.** Outside H1 no rule reviewer covers those fields.
- **F3a** covers only what the factor table decides. A broader filter for
  every claim about the methodology was not built.

On t2, F1 + F3a lower the false positives from 96 to 50. The one TP they drop
is a coincidence with a false claim.

### Reviewer B (`review/llm/reviewer_b.py`)

- B checks one finding per model call and answers `keep`, `drop` or
  `recategorize`. It never adds a finding.
- It gets the three documents in full, because the deciding sentence can be
  anywhere, plus the finding and the result of the automatic check of A's
  quotes. It does not see the other findings of the case.
- B's own evidence for a `keep` or `recategorize` must be verified by
  `review/evidence.py`, otherwise the finding is dropped (`drop_unverified`).
  An invalid answer after one retry, or a failed request, keeps A's finding
  unchanged.
- B uses the same model and server settings as A, with `max_tokens` 1024.

**From b1 to b2.** Prompt b1 is a negative result. It dropped every TP
together with the false positives (0 / 0 / 48 on t2-f13a), and in several
drops its reason stated the fact that proves the defect. b2 changes the
prompt and the answer format:
- the analysis comes first and the decision last, and they must agree;
- `keep` and `drop` have symmetric conditions;
- a failed automatic check is not a ground for `drop`;
- a step is `infeasible` if it does not match the route, interface or state
  that the documents state, without a sentence that rules it out;
- `unsupported` also covers a rating without a rationale and a residual value
  without a verified measure.

On t2-f13a, b2 gives 2 / 20 / 46: it keeps both TPs and removes 30 of 50
false positives. The final prompt of B is b2. There is no b3.

### Hybrid reviewer H1 (`review/hybrid.py`)

    H1 = rules + (A v1 → F1 + F3a → B b2 → F2)

- The order is fixed. F1 and F3a come before B to save model calls. F2 comes
  after B, so B's evidence decides whether a finding cites free text.
- The rule findings never pass through B or a filter.
- An LLM finding with the same `(scenario_id, object_id, category, field)` as
  a rule finding of the case is dropped, and the rule finding stays. Fields
  are compared without list indices. A finding without a field falls back to
  the first three parts.
- The field is part of the key because evaluation counts an extra match as a
  duplicate, not as a false positive, so a coarser key gains nothing. It
  could lose an L-tier finding that shares a node and a category with a rule
  finding.
- H1 without B is reported as an ablation.

On dev, H1 gives 40 / 20 / 8, against 40 / 47 / 8 without B and 39 / 0 / 9
for the rules alone.

### Prompt v2 of reviewer A is a negative result

Prompt v2 added a checklist of defect types, stricter evidence rules and
more "Not defects". On dev it gave 8 / 179 / 40 against 3 / 96 / 45 for v1.
It fixed the invalid evidence and the known-issue findings, and it added 83
false positives, partly of a kind that v1 did not have. Its real L-tier
recall is 0/9: c-f5314d, first counted as a detection, only repeats that a
step needs physical access. A stays on prompt v1, and there is no v3.

### Test

The frozen configurations are in
[test-configs.md](../experiments/test-configs.md). H1 with b2 is the main
configuration. A and B each run once on test, and the other configurations
are composed locally from these runs.

## Consequences

- **B is a self-check.** It uses the same model as A and can share its
  misreadings. 16 of the 20 false positives left are one of them: "needs
  physical access" against "the debug header is unlocked". The wider
  definition of `infeasible` in b2 may contribute; this was not tested. A
  different model as B is future work.
- **The L-tier gain is optimistic.** It is one defect, c-f5314d, and B's
  reason for dropping it was one of the grounds for changing b1 into b2. The
  dev result does not show that b2 generalizes.
- **Decision and analysis still disagree in places.** B keeps c-4ca6e2 with
  an analysis that ends with "feasible, not infeasible".
- **B's drops are not reliable.** Of 39 real defects of the rule run, b2 keeps
  25 (b1: 22). On the 27 `contradiction` and `infeasible` ones it keeps 17
  (b1: 22), and it loses all 8 findings on reference fields that hold several
  IDs or extra text. H1 is not affected, because the rules bypass B, but an
  L-tier finding of A can be lost in the same way.
- The rule run holds only M-tier defects with precise claims. It says nothing
  direct about B on the L tier.
- **Dev has 9 L-tier defects.** One defect is 11 percentage points of recall,
  and the interval for 1/9 is [0.020, 0.435]. No choice between LLM
  configurations is statistically supported on the L tier.
- The filters, prompts and H1 were tuned on dev only. The clean cases have
  the same content in both splits (ADR 0002), so false positives on the
  baseline text are not held out. Test reports give precision with and
  without the clean cases.
