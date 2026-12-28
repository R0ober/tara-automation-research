# Reviewer B b3 and the overlap rule

Input: the final checker runs `d-feas3-*-r1`, `d-claim2-*-b8192-r1`,
`d-rat1-*-r1` and `d-ctl1-*-r1` on v1 dev (43 cases) and tune (41 cases),
combined with `review/llm/combine.py`. The holdout set is not used here.

## Overlap rule: the three local treatments

Two findings overlap if one is infeasible, the other unsupported, and both name
the same object and field. There are 5 such pairs on v1 dev and 7 on tune, all
between feasibility and claim, all on a step with an infeasible defect. The
fourth treatment (both go to B, which may recategorize) needs the run of B.

Chain without B: rules + (checkers -> F1 + F3a -> F2). F1, F3a and F2 drop
nothing; the duplicate key removes 2 to 4 findings on v1 dev and none on tune.

| Set | Kept | TP/FP/FN | M | L | FP per case | class a | class c |
| --- | --- | --- | --- | --- | --- | --- | --- |
| v1 dev | infeasible | 48/11/0 | 39/39 | 9/9 | 0.256 | 8 | 3 |
| v1 dev | unsupported | 45/16/3 | 39/39 | 6/9 | 0.372 | 8 | 8 |
| v1 dev | both | 48/16/0 | 39/39 | 9/9 | 0.372 | 8 | 8 |
| tune | infeasible | 33/8/1 | 4/4 | 29/30 | 0.195 | 8 | 0 |
| tune | unsupported | 26/15/8 | 4/4 | 22/30 | 0.366 | 8 | 7 |
| tune | both | 33/15/1 | 4/4 | 29/30 | 0.366 | 8 | 7 |

- Class a is a finding on a baseline object, class c a finding with the wrong
  category on an object with a defect. Known-issue findings (66 and 56) are
  not in this table.
- Keeping the infeasible finding is best on both sets: it removes all 12
  overlaps, and each removed finding is a false positive.
- Keeping the unsupported finding loses the infeasible defect of all 12 pairs.
  On v1 dev, two of them are I1 defects, which the rules still find.
- c-a759a0 (U3) is found under every treatment. Feasibility v3 no longer
  reports it, so there is no pair. This also means that the case for which the
  rule was doubted does not test the rule any more.
- The only missed L defect is c-93f4fc (U2, tune).
- The prompts were tuned on these two sets. The recall is therefore biased
  upwards.

## Reviewer B: prompt b3

Grounds for the changes against b2:

- **Input:** B gets an excerpt of the TARA, not the whole of it.
- **Boundary infeasible / unsupported:** section 3 of the design; c-f5314d and
  c-4e135d (v1 dev), c-b50e22 (tune).
- **Two "not a defect" rules**, on assumptions and on open evidence: section 6
  of the design, from the checker prompts.
- **Not in the design:** the definition of a contradiction by a requirement, and
  the "not a defect" rule on requirements. Both follow control v1. Without the
  definition, b2 gives B no reason to keep a C8 defect such as c-57baa8 (v1
  dev). Without the rule, B would judge requirements by another standard than
  the checker.

## Reviewer B: input and calls

A request holds both documents in full, the object and the TARA context that
the checker saw, and one finding with the result of its evidence check. The
rest of the TARA is not shown, so equal findings on equal objects share a
request across cases.

B is planned on the findings with both sides of each overlap. The answers then
serve all four treatments without another model call.

| Run | Findings | Distinct requests |
| --- | --- | --- |
| d-b3-v1dev-r1 | 96 | 29 |
| d-b3-tune-r1 | 100 | 45 |

At 125 s per call this is 154 min, so it is split into three jobs of 25, 25 and 24
calls (about 52 min each, at most about 81).

## Results of reviewer B b3

Bundles `d-b3-r1-s1` to `-s3`, Minerva jobs 334756, 334757 and 334758 (L40S,
neptune), code commit `439ffd7`, config SHA-256 `8e5138107752`. 74 requests,
no invalid answer, no retry. Job times 44, 48 and 42 min.

Runs: `d-b3-{v1dev,tune}-r1` hold the answers for both sides of each overlap.
`d-b3-{v1dev,tune}-infeasible-r1` are planned on the findings after the overlap
rule; their requests are a subset, so they use the same answers. `-h` is the
run after F2 and the rules.

**Full configuration:** rules + (checkers -> F1 + F3a -> keep infeasible -> B b3
-> F2).

| | v1 dev without B | v1 dev with B | tune without B | tune with B |
|---|---|---|---|---|
| TP / FP / FN | 48 / 11 / 0 | 48 / 0 / 0 | 33 / 8 / 1 | 33 / 0 / 1 |
| M recall | 39/39 | 39/39 | 4/4 | 4/4 |
| L recall | 9/9 | 9/9 | 29/30 | 29/30 |
| FP per case, evaluation | 0.256 | 0 | 0.195 | 0 |
| FP per case, by reason | 0.256 | 0 | 0.195 | 0 |
| Known-issue findings | 66 | 33 | 56 | 28 |

The missed defect is still c-93f4fc (U2), which no checker reports.

| Decisions of B | keep | drop | recategorize | drop_unverified | b_invalid |
|---|---|---|---|---|---|
| v1 dev (91 findings) | 45 | 44 | 1 | 1 | 0 |
| tune (93 findings) | 57 | 36 | 0 | 0 | 0 |

- **Drops:** all 19 false positives (11 and 8) and 61 known-issue findings on
  CSR-BRK-03.1 (33 and 28).
- **CSR-OTA-02.2:** the finding on the baseline text is dropped, also in the
  clean case c-de5c78 of both sets. All 14 false positives of control are gone,
  and C8 stays at 8/8.
- **True positives that B removes:** none in the full configuration. In the LLM
  part alone it loses two I1 defects of v1 dev (M tier), which the rules find:
  c-ac6ea3 and c-4ca6e2 (see below).
- **Overlap, fourth treatment** (both findings go to B): v1 dev 48/0/0, tune
  33/1/1 (0.024 per case), same recall, 12 more requests. The false positive is
  c-26be46. Keeping the infeasible finding stays the better rule.
- **Budget:** 27 of 74 answers used up the budget of 4096 (16 of 29 on v1 dev,
  11 of 45 on tune). In the full configuration it is 18 of 62.
- **Time:** mean 107 s per request, longest 153 s. The full configuration needs
  45 min of B on v1 dev and 60 min on tune.

Claude read all 74 analyses. No decision contradicts its own analysis.

## Limitations of the B results

- **No false positive is an optimistic result.** The "not a defect" rules of b3
  were written from the false positives of these two sets, CSR-OTA-02.2 among
  them. Many of the 19 dropped findings also repeat the same or a similar text.
- **B is not stable** in three places:
  - CSR-BRK-02.1 and CSR-BRK-03.1 are the same known issue (B2), and
    `target_components` names the right component in both. B keeps the first and
    drops the second because the list names that component.
  - c-26be46: for the same text of one step, B confirms `infeasible` on one
    finding and changes the other to `contradiction`.
  - c-3fe6e6: B finds the right reason (COMP-JGW is not defined), but the output
    keeps the half wrong claim of the checker, because B does not rewrite claims.
- **A wrong quote of B removes a real defect.** On c-ac6ea3 (I1, M tier) B
  decides `keep`, but quotes the list of endpoints as `["COMP-TCU"]`. The quote
  is not found, so the finding becomes `drop_unverified`. The rules find this
  defect; an L-tier finding could be lost in the same way.
- c-4ca6e2 (I1, M tier): B changes the category to `contradiction`, and F2 then
  drops the finding. The rules find this one too.

## Decisions after the run of B (author, 2026-12-28)

- **Full configuration:** rules + (feasibility v3 / claim v2 / rationale v1 /
  control v1 -> F1 + F3a -> overlap rule "keep infeasible" -> B b3 -> F2).
- control gets no fourth version. By the rule set before the run of B, it was
  only needed if B kept the finding on CSR-OTA-02.2.
- Next: the plan of [holdout look 2](2026-12-28-holdout-look-2-plan.md).
