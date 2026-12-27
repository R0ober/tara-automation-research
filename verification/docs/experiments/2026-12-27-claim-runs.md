# Claim checker of reviewer D: runs on v1 dev and tune (I6)

Design: [2026-12-27-reviewer-d-design.md](2026-12-27-reviewer-d-design.md).
"Reason right" is Claude's reading of each answer against the label evidence;
nobody has checked this reading. The false-positive classes are those of
`report_d.py`.

## Bar, set by the author before any result (2026-12-27)

- At least 10 of the 13 L-tier `unsupported` defects of v1 dev and tune (U3
  10, U2 2, U5 1) for the right reason.
- No false positive on an unchanged baseline object. Objects of test scenarios
  count too, but never ground a prompt change.
- At most 1 of the 5 correct added steps of tune is reported.
- If 4 prompt versions do not reach this: stop and report.

Listed separately, for the ablation of the overlap rule: steps with an
`infeasible` defect that claim reports as `unsupported`.
