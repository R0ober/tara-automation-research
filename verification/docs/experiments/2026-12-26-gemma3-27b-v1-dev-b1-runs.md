# Runs a2b1-r1 and t2b1-r1 (reviewer B, dataset v1, dev)

Date: 2026-12-26. Step 10, first dev runs of reviewer B
([design](2026-12-17-reviewer-b-design.md)). B checked two post-filtered
reviewer A runs:
- `gemma3-27b-v1-dev-a2-r1-f13a`: prompt v2, F1 + F3a
  ([record](2026-12-17-gemma3-27b-v1-dev-a2-r1.md));
- `gemma3-27b-v1-dev-t2-f13a`: prompt v1, F1 + F3a
  ([record](2026-12-17-gemma3-27b-v1-dev-t2-analysis.md)).

## Result in short

**B with prompt v1 (b1) is a negative result.** It is biased towards `drop`,
and its decisions do not follow from its own reasons: in several drops the
reason states the fact that proves the defect.

- B removes almost every FP (106 of 111 and 50 of 50), and also every TP
  (6 of 6 and 2 of 2). c-f5314d is lost in both runs.
- With B, H1 finds nothing that the rule reviewer does not find: 39 / 5 / 9
  on a2-r1 and 39 / 0 / 9 on t2, against 39 / 0 / 9 for the rules alone.
- The only findings B kept on t2 are the 29 copies of the known issue B9.

## Runs

| Item | a2b1-r1 | t2b1-r1 |
|---|---|---|
| Run ID | `gemma3-27b-v1-dev-a2b1-r1` | `gemma3-27b-v1-dev-t2b1-r1` |
| Minerva job | 332055, L40S, neptune | 332056, L40S, neptune |
| Code staged | `a2071e2` (not dirty) | `02c54ab` (not dirty) |
| Job time / review time | 15 min 57 s / 14 min 38 s | 12 min 44 s / 11 min 25 s |
| Findings checked | 118 | 81 |
| Largest prompt (tokens) | 23,493 | 23,497 |

Both runs:
- The B prompt is `reviewer_b.system.txt` v1, SHA-256
  `0359e045c7bdcee24e9abf70541bfc7013f6689ac6c640d36e2e820a6b0376bb`.
- The model config is `minerva-gemma3-27b-b.json`, SHA-256 `ce639446…`.
- The dataset manifest SHA-256 is `b3f5e8d2…`.
- The reviewer code, configs and Minerva scripts are the same at the two
  staged commits; only documentation changed between them.
- All 43 cases are `ok`: one call per finding, no retry, no suspected
  truncation.
- Output: `verification/runs/minerva/<run_id>/` (not in git). The fetched
  files have the same hashes as the remote ones.

### Failed first submission of a2b1-r1

Job 325619 was submitted on 2026-12-17 and ran on neptune. It failed after
5 min 3 s: the model server was not ready within 300 s, GPU memory stayed at
435 MiB, and `server.log` stops while the model loads. The reviewer never
started, so there are no results. The cause is not known. Jobs 332055 and
332056 later ran on the same node without a problem, with a load time of
65 s.

The same bundle was resubmitted unchanged as job 332055, with the same run
ID. A comparison of the two remote run directories confirms this: `job.sh`
is identical, and `input/` differs only in the `__pycache__` folders that
Python wrote while job 332055 ran.

## Metrics (reviewer B output)

| Run | TP / FP / FN | Precision (95% CI) | Recall (95% CI) | M recall | L recall |
|---|---|---|---|---|---|
| a2-r1-f13a (input) | 6 / 111 / 42 | 0.051 [0.024, 0.107] | 0.125 [0.059, 0.247] | 5/39 | 1/9 |
| a2b1-r1 | 0 / 5 / 48 | 0.000 [0.000, 0.434] | 0.000 [0.000, 0.074] | 0/39 | 0/9 |
| t2-f13a (input) | 2 / 50 / 46 | 0.038 [0.011, 0.130] | 0.042 [0.012, 0.140] | 1/39 | 1/9 |
| t2b1-r1 | 0 / 0 / 48 | undefined (no TP or FP) | 0.000 [0.000, 0.074] | 0/39 | 0/9 |

The field-level and differential views give the same TP / FP / FN. No FP is
left on the clean or benign cases. The intervals are too narrow, because the
cases are near-copies of one baseline.

### Decisions

| Decision | a2b1-r1 | t2b1-r1 |
|---|---|---|
| keep | 5 | 29 (all B9, a known issue) |
| recategorize | 0 | 0 |
| drop | 113 | 52 |
| drop_unverified | 0 | 0 |
| b_invalid | 0 | 0 |
| b_error | 0 | 0 |

The 113 drops are 106 FPs, 6 TPs and 1 duplicate. The 52 drops are 50 FPs
and 2 TPs.

### Latency

| | a2b1-r1 | t2b1-r1 |
|---|---|---|
| Per finding, mean / max | 7.4 s / 15.6 s (c-dc5510) | 8.4 s / 17.1 s (c-7b5ac5) |
| Per case with findings, mean / max | 22.4 s / 37.2 s (c-73288e) | 17.1 s / 23.6 s (c-df9ff6) |

## False positives removed, by pattern

Findings were assigned to the patterns of the earlier records by category,
object, field and claim. The input counts equal the recorded ones.

| Pattern | a2-r1-f13a: FP in | removed | left | t2-f13a: FP in | removed | left |
|---|---|---|---|---|---|---|
| P1 (+P1b) | 28 | 27 | 1 (c-dc5510) | 31 | 31 | 0 |
| P2 | 0 | – | – | 0 | – | – |
| P3 (+P3b) | 2 | 2 | 0 | 0 | – | – |
| P4 | 22 | 22 | 0 | 3 | 3 | 0 |
| P5 + P6 | 6 | 3 | 3 (c-47b56a, c-ac6ea3, c-af743f) | 11 | 11 | 0 |
| P7 | 23 | 22 | 1 (c-73288e) | 5 | 5 | 0 |
| P8 | 30 | 30 | 0 | 0 | – | – |
| Total | 111 | 106 | 5 | 50 | 50 | 0 |

F1 and F3a had already removed all of P2 and most of P3. The three P5 + P6
FPs left are the same claim on `AT-OTA-03-B2`.

## True positives lost

| Run | Case (operator, tier) | B's reason | Assessment |
|---|---|---|---|
| t2b1 | c-f5314d (I4, L) | The documents state the required access, and the OBD-II route does not meet it: "sufficient to make the attack path infeasible". Then: they do not "explicitly" rule the path out | wrong drop; B sees the defect and rejects it on the word "explicitly" |
| a2b1 | c-f5314d (I4, L) | Needing physical access is not an infeasibility | follows the prompt; see below |
| a2b1 | c-004d68 (C3, M) | Computes 19 against the stated 15, then says that the TARA does not state how the total is calculated | wrong drop |
| a2b1 | c-eb61ae (C3, M) | The equipment score is 0 in the TARA and in the methodology | wrong drop; the table gives Specialized = 4 |
| a2b1 | c-3f6f05 (I1, M) | Confirms that `INT-WIFI-AP` is the wrong interface, but the automatic check failed on A's quotes | wrong drop; B could have quoted its own evidence |
| a2b1 | c-4ca6e2 (I1, M) | The BPSU does not have the interface, but a path to it exists through other components | wrong drop |
| a2b1 | c-61eb0a (C1b, M) | The sum is 15, as stated | correct drop; the TP was a coincidence |
| t2b1 | c-4ca6e2 (I1, M) | The two quoted statements do not conflict | correct drop; the TP was a coincidence |

The duplicate on c-eb61ae is also a wrong drop: B computes 11 against the
stated 15 and still calls the total correct.

### Correction: c-f5314d in a2-r1

The a2-r1 record counts c-f5314d as a real detection. Its claim, read again,
is that the SWD header "is only accessible with physical access to the pedal
box". It does not mention the OBD-II route, which is the injected defect, and
its field is `target_interface`, not `technical_detail`. The same claim
appears on `AT-BRK-01-B3` of the same case, where it is a P1 FP. The TP is
better read as a location coincidence. The real L recall of a2-r1 is then
0/9, and only the t2 finding describes the defect. The metrics do not change.

### Reading

- In four of the wrong drops (c-f5314d on t2; c-004d68, c-3f6f05 and
  c-4ca6e2 on a2-r1), B's reason states the fact that proves the defect and
  then argues against it.
- `drop_unverified` is 0 in both runs. The evidence check never decided an
  outcome; the model's own `drop` did.
- Conjecture, not tested: the "Decision" section of the B prompt gives many
  conditions for `drop` and few for `keep`, and its infeasible definition
  asks for an explicit exclusion. Both may push B towards `drop`. The
  failed-check flag may add to it: 18 of 113 and 12 of 52 drop reasons
  mention the automatic check.
- Few inputs are real defects (at most 5 in a2-r1-f13a and 1 in t2-f13a), so
  the runs say little about B's recall in general.

## Hybrid H1 with B (rules + B run → F2)

Made with `review/hybrid.py` from the rule run `rules-v1-dev`. Output:
`verification/runs/hybrid/<run_id>-h1` (not in git). F2 dropped nothing and
there were no duplicates of a rule finding in either composition.

| Configuration | TP / FP / FN | Precision (95% CI) | Recall (95% CI) | M recall | L recall | FP on clean/benign |
|---|---|---|---|---|---|---|
| Rules alone | 39 / 0 / 9 | 1.000 [0.910, 1.000] | 0.812 [0.681, 0.898] | 39/39 | 0/9 | 0 |
| H1 without B, a2-r1 | 40 / 89 / 8 | 0.310 [0.237, 0.394] | 0.833 [0.704, 0.913] | 39/39 | 1/9 | 7 |
| H1 with B, a2b1-r1 | 39 / 5 / 9 | 0.886 [0.760, 0.951] | 0.812 [0.681, 0.898] | 39/39 | 0/9 | 0 |
| H1 without B, t2 | 40 / 47 / 8 | 0.460 [0.359, 0.564] | 0.833 [0.704, 0.913] | 39/39 | 1/9 | 3 |
| H1 with B, t2b1-r1 | 39 / 0 / 9 | 1.000 [0.910, 1.000] | 0.812 [0.681, 0.898] | 39/39 | 0/9 | 0 |

- Against the ablation, B removes 84 FPs on a2-r1 and 47 on t2, and costs the
  one L-tier TP in both.
- All TPs of H1 with B come from the rules. The precision gain is the
  removal of the LLM side, not a better LLM side. On a2-r1 the LLM side adds
  5 FPs and no TP, so H1 is worse than the rules alone. On t2 it adds only
  the 29 B9 known issues.

## Decisions

Decided by the author on 2026-12-26:
- B gets a revised prompt, b2
  ([change record](2026-12-26-reviewer-b-prompt-v2.md)).
- Reviewer A is fixed to prompt v1. Prompt v3 is not done for now.
