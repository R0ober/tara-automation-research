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
