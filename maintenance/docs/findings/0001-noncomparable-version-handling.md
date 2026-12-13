# Finding 0001: non-comparable version markers yield contradictory applicability

Status: Open

Date: 2026-12-13

Found during: evaluation Set A (pre-registered)
Justified independently of: the annotation labels

## Observation

Two records with the same input shape — every matching `cpe_match` rule carries
the version marker `-` — produce different applicability values:

| Case | Record | Rules | Applicability | Decision |
| --- | --- | --- | --- | --- |
| EV-021 | CVE-1999-0524 | 14, all `-` | `UNKNOWN` | `unresolved` |
| EV-037 | CVE-2020-22283 | 1, `-` | `NOT_APPLICABLE` | `no_review` |

## Why this is a defect, not a labelling question

1. The configuration specification treats a version that cannot be compared as
   `UNKNOWN`. A `-` marker is not a version that excludes the installed
   software; it states that no version applies to the criterion.
2. The same input shape yields two different applicability values, so the result
   depends on the number or ordering of rules rather than on the evidence.
3. Consequence A — silent negative: EV-037 returns `no_review` for a record whose
   applicability cannot be established. This contradicts the subproject's stated
   rule that insufficient information must never become a negative decision.
4. Consequence B — spurious review: when the same shape appears on a CVE the TARA
   references (EV-022, CVE-2020-24490), `NOT_APPLICABLE` triggers the
   negative-conflict rule and produces `review_required` on evidence that does
   not support it.

Both consequences were observed in the same evaluation, but neither depends on
the labels: each is a contradiction between the tool's output and its own
specification.

## Scope

Records with numeric versions, and exact non-numeric versions such as
`2.2.15_pre20`, compare correctly and are not affected.

## Next step

Fix the `-` handling so that a matching product rule with a non-comparable
version contributes `UNKNOWN` rather than a negative match. Validate the fix on
the held-out Set B, which contains two controlled `-` cases derived from real
records.

Set A is the pre-registered evaluation and MUST NOT be re-scored after the fix.
The report states both numbers: the pre-fix result on Set A and the post-fix
result on Set B.
