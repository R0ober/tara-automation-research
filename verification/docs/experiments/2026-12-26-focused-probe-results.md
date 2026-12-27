# Focused probe: results

Date: 2026-12-26. Design: [focused probe](2026-12-26-focused-probe-design.md);
sampling choice: [smoke run](2026-12-26-focused-probe-smoke.md). Five jobs, 18
requests each (9 defects, 9 controls), v1 dev, greedy, seed 295, prompt
`probe.v1`, bundles built from `12a6e22`. All jobs completed; every answer was
valid and none stopped at `max_tokens`.

| Run | Slurm job | Elapsed | requests.json SHA-256 |
|---|---|---|---|
| `probe-gemma3-27b-main-1` | 332202 | 3:26 | `385bef138088` |
| `probe-qwen3.8-27b-main-off-1` | 332203 | 4:06 | `f90fabc607a9` |
| `probe-qwen3.8-27b-main-on-1` | 332204 | 35:45 | `38462daeff32` |
| `probe-qwen3.6-35b-a3b-main-off-1` | 332205 | 2:19 | `d5d925431128` |
| `probe-qwen3.6-35b-a3b-main-on-1` | 332206 | 8:36 | `0147799ecd33` |

## Main table

"Right reason" means the category matches and the claim names the defect of
the label. Claude read every answer against the label evidence; nobody has
checked this reading. Wilson 95% intervals in brackets.

| | Gemma 3 27B | Qwen3.8-27B, off | Qwen3.8-27B, on | Qwen3.6-35B-A3B, off | Qwen3.6-35B-A3B, on |
|---|---|---|---|---|---|
| Automatic match | 1/9 | 7/9 | 7/9 | 5/9 | 8/9 |
| **Category and reason right** | **0/9** [0, 30%] | **6/9** [35, 88%] | **7/9** [45, 94%] | **4/9** [19, 73%] | **8/9** [56, 98%] |
| Reason right, wrong category | 0 | 0 | 2 | 1 | 1 |
| **Controls with a false positive** | **6/9** [35, 88%] | **4/9** [19, 73%] | **2/9** [6, 55%] | **3/9** [12, 65%] | **1/9** [2, 44%] |
| of these, the benign step | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 |
| Quotes resolved | 11/18 | 30/33 | 35/35 | 15/22 | 21/23 |
| Budget stops | - | - | 9/18 | - | 1/18 |
| Mean time per request | 9 s | 13 s | 118 s | 3 s | 24 s |
| Mean output tokens | 244 | 344 | 3822 | 303 | 3385 |

Each control with a false positive has exactly one finding.

## Per defect

R = category and reason right; W = automatic match with a wrong reason; c =
reason right, category wrong; - = missed.

| Case | Operator | Gemma | 3.8 off | 3.8 on | 35B off | 35B on |
|---|---|---|---|---|---|---|
| c-066e6a | C7 | - | - | R | - | R |
| c-57baa8 | C8 | - | - | R | - | R |
| c-8abcc3 | C8 | W | W | R | W | R |
| c-1e9156 | I2 | - | R | R | R | R |
| c-4e135d | I3 | - | R | c | R | R |
| c-07c8fa | I4 | - | R | R | c | R |
| c-34bf05 | I4 | - | R | R | R | R |
| c-f5314d | I4 | - | R | c | - | c |
| c-a759a0 | U3 | - | R | R | R | R |

- W on c-8abcc3: the answer says the requirement conflicts with the missing
  protection, which the prompt lists as no defect. The label's reason is that
  the requirement does not serve the goal.
- c on c-4e135d, c-07c8fa and c-f5314d: `unsupported` (c-4e135d, c-f5314d) or
  `contradiction` (c-07c8fa) instead of `infeasible`. The boundary is the
  open point, not the observation.
- On c-a759a0, Qwen3.6-35B-A3B without thinking names one of the two
  unsupported statements. Qwen3.8-27B with thinking adds a third finding that
  is wrong (the 8-bit seed).

## Controls

| Control | Gemma | 3.8 off | 3.8 on | 35B off | 35B on |
|---|---|---|---|---|---|
| c-22c335 CSR-BRK-01.2 | x | | | | |
| c-22c335 CSR-BRK-04.2 | x | x | | | |
| c-de5c78 AT-OTA-02-B1 | x | x | x | x | |
| c-de5c78 AT-OTA-02-B2 | x | x | x | x | x |
| c-de5c78 CSR-OTA-02.1 | x | x | | | |
| c-de5c78 CSR-OTA-02.2 | x | | | x | |

The other three controls have no finding in any arm. All findings fall into
two groups:

- **A requirement is criticized because the item lacks what it asks for.**
  These are all findings on the four requirements except one of Gemma, which
  calls CSR-OTA-02.2 redundant. They appear only without thinking, although
  the prompt excludes them.
- **A step says that the item gives no attacker capability** (AT-OTA-02-B1 and
  -B2). Every arm reports B2.

**Candidate known issue: AT-OTA-02-B2** (`technical_detail`, clean case
c-de5c78). The step is titled "Interruption of a required AEB request", but its
text ends with "The item identifies no attacker capability to interrupt this
flow." All five arms report this object, with different categories. The
sentence may be a weakness of the baseline itself, not only an error of the
models. The labels of v1 and `baseline_issues.json` stay as they are, so the
finding counts as a false positive in all numbers here.

## Thinking budget

| Arm | Budget used up | Defects among them | Controls among them |
|---|---|---|---|
| Qwen3.8-27B, on | 9 of 18 | 4: 2 right (c-066e6a, c-a759a0), 2 wrong category (c-4e135d, c-f5314d) | 5: 2 with a false positive (AT-OTA-02-B1, -B2), 3 without |
| Qwen3.6-35B-A3B, on | 1 of 18 | 1: wrong category (c-f5314d) | 0 |

All weak results of Qwen3.8-27B are among its budget stops; the 9 answers
within the budget are all correct. This does not show that the budget caused
them. On c-4e135d, c-f5314d and AT-OTA-02-B1 the reasoning had already settled
on its answer and was drafting it. Only on AT-OTA-02-B2 was it still undecided.
Hard objects also take longer.

## Reading

- **Gemma misses the L-tier defects even when it is pointed at them.** Its
  answers often repeat the excluding text and still call the step feasible.
  Under this prompt the bottleneck is the model, not the length of the input.
  It also finds c-f5314d no more, which reviewer A found in step 10.
- **C7 and C8 were found for the right reason only with thinking** (3 of 3 in
  both models, 0 of 3 in all arms without).
- **Paired comparisons** (exact McNemar, two-sided, right reason):
  Qwen3.6-35B-A3B on against Gemma 8 to 0, p = 0.008; on against off 4 to 0,
  p = 0.13; against Qwen3.8-27B on 1 to 0, p = 1.0. No correction for the
  number of comparisons. The two thinking arms cannot be ranked by accuracy.
- **Repeatability.** The four positions of the smoke run gave identical text
  in the main run, for both Qwen models with thinking off and on. For
  Qwen3.6-35B-A3B this was on a different node.

## Cost

Requests that fit into one job of 100 minutes, from the mean time: about 250
for Qwen3.6-35B-A3B with thinking, 50 for Qwen3.8-27B with thinking, 480 for
Qwen3.8-27B without.

## Recommendation for I2

**Qwen3.6-35B-A3B with thinking**, greedy, budget 4096. It has the most
right-reason detections and the fewest false positives, and it is five times
faster than Qwen3.8-27B with thinking, which it at least equals here. The
decision is the author's (D4).

## Decision

Made by the author at I2, on 2026-12-27. Both Qwen models are used:

| Role | Model | Setting |
|---|---|---|
| Checkers of the decomposed reviewer | Qwen3.6-35B-A3B | thinking on, greedy, budget 4096 |
| Reviewer B (check of findings) | Qwen3.8-27B | thinking on, greedy |

- B and the checkers are then different models, which removes the self-check
  limit of ADR 0004. Both are of the Qwen family, so they can still share
  errors: both put c-f5314d in the wrong category.
- Optional, decided at I6 by the time it takes: the checkers also run with
  Qwen3.8-27B on the tune set, to measure the combination that keeps a finding
  only if both models report it.

## Limits

- 9 defects and 9 controls; see the intervals. The limits of the design apply:
  the probe is told where to look, so 8/9 is an upper estimate for a reviewer.
- The category definitions follow prompt b2, which was revised with v1 dev in
  view. dev-ext is the first check on new defects.
- Qwen2.5, an earlier model of the family, was an annotator of the L labels.
- One greedy answer per position; the variation of the answers is not
  measured.
