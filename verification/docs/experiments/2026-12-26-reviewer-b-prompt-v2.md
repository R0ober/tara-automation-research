# Reviewer B prompt v2 (b2): change record

Date: 2026-12-26. Step 10. File: `review/llm/prompts/reviewer_b.v2.system.txt`,
selected with `--prompt-version v2`. Prompt v1 (b1) is unchanged and stays the
default. Each run records the version and the SHA-256. SHA-256 of b2:
`6e658ece9ae6b57f2a614d036206394fc9e3cc875d4b71500054bd288791dea4`.

## Decisions of the author

- B gets one revised prompt, b2, because b1 is a negative result
  ([b1 runs](2026-12-26-gemma3-27b-v1-dev-b1-runs.md)).
- Reviewer A is fixed to prompt v1 (run t2). Prompt v3 of A is not done for
  now.
- B is also measured on the rule reviewer's dev run.

## Changes from b1 to b2

The evidence is B's own reasons in runs a2b1-r1 and t2b1-r1, and the keep
rate over both runs: 34 of 199 findings (17 %), 29 of them the known issue
B9.

| # | Change | Evidence |
|---|---|---|
| 1 | The answer is `{analysis, category, evidence, decision}`, with the analysis first and the decision last. The response schema has the same order. `analysis` replaces `reason`. The prompt says that the decision must agree with the analysis | b1 decided first and explained afterwards. In c-f5314d (t2b1) the reason says that the evidence is "sufficient to make the attack path infeasible", and in c-004d68 (a2b1) it computes 19 against the stated 15. Both were dropped |
| 2 | Symmetric rules for `keep` and `drop`: the text supports the defect, or it does not. The two mistakes are called equally serious. The long list of drop conditions is gone | Overall keep rate; b1 listed six conditions for `drop` and one for `keep` |
| 3 | A failed automatic check is information about the citation, not a ground for `drop`. B looks for the text itself | 30 of the 165 drop reasons mention the check. In c-3f6f05 (a2b1) B confirms the defect and drops it because of the check |
| 4 | A recomputed value decides in both directions: different supports the defect, equal does not | c-004d68, and the same pattern on c-eb61ae (a2b1) |
| 5 | `infeasible` no longer needs a statement that the step is impossible. A step whose access route, interface or vehicle state does not match what the documents state, or is excluded by them, is infeasible. The evidence rule and the infeasible / unsupported boundary follow | c-f5314d (t2b1): dropped because the documents do not "explicitly" rule the path out |
| 6 | The precondition bullet of "Not defects" follows change 5: a step that uses the route the documents state, and only needs a precondition for it, is not a defect | keeps the P1 drops, which were correct in b1 |
| 7 | Phrases for a reviewer who reports defects ("do not report it", "before you report it") are reworded for one who checks them | they only push towards `drop` |
| 8 | `unsupported` also covers a rating or scored step without a rationale, and a residual risk or feasibility filled in although no security measure has been verified | the defect-type list (U1, U6) and the checklist of A v2 name both; b1's definition did not. Found when the rules run was checked as a source: its 12 `unsupported` findings are all of these two kinds. No B verdict was involved |

Changes 1, 2 and 5 were set by the author. Changes 3, 4, 6 and 7 were
proposed with the draft and accepted; change 8 was accepted before any b2
run.

Change 3 is only about how B reads the result of the automatic check on A's
evidence. The code rule for B's own evidence (decision B2 of the design) is
unchanged: a `keep` or `recategorize` whose evidence is not verified is
`drop_unverified`.

No change uses the wording, IDs or values of a case. The prompt passes the
leak tests. The "Methodology" and "IDs" sections are those of b1; the
definitions and "Not defects" are no longer those of A v2, and the test that
required this now covers b1 only.

Not changed: the model, the model config (`max_tokens` 1024), the request
content, and the rules that turn an answer into an effective decision.

## Evaluation of B

Results: [b2 runs](2026-12-26-gemma3-27b-v1-dev-b2-runs.md).

One run cannot show both kinds of error, so B checks two source runs. b1 also
checks the rules run, as a control on the same 39 real defects:

| Run | Source | What it measures |
|---|---|---|
| `gemma3-27b-v1-dev-t2b2-r1` | `gemma3-27b-v1-dev-t2-f13a`, 81 findings: 2 TP, 50 FP, 29 known issues | how many FPs B removes; whether c-f5314d is kept |
| `gemma3-27b-v1-dev-rulesb2-r1` | `rules-v1-dev`, 39 findings, all TP | how many real defects b2 drops |
| `gemma3-27b-v1-dev-rulesb1-r1` | the same, checked with b1 | the same for b1, as the control |

For the rules runs:
- The wrong-drop rate is (`drop` + `drop_unverified`) / 39, with a Wilson
  interval. `b_invalid` and `b_error` keep the finding without a verdict of B
  and are reported separately, as is `recategorize`.
- The rule run has the run format that B reads: 43 cases, the same TARA
  hashes, 39 valid findings on 31 cases, every evidence item resolved.

Limits of the rules run:
- All 39 defects are M-tier. The claims are precise and every quote
  resolves, so they are easier to confirm than findings of A. The result says
  nothing direct about the L tier.
- All 12 `unsupported` findings are of two kinds that only b2's definition
  names (change 8): a rating or scored step without a rationale (7), and a
  residual value filled in before the residual risk is assessed (5). b1 may
  drop them because of its definition, not because of a bias. The results are
  therefore reported per category, with the 27 contradiction and infeasible
  findings on a row of their own.
