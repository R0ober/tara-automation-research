# 0002: Dev and test split, and the freeze of dataset v1

Status: Accepted

## The problem

The rule-based reviewer and the LLM prompt are tuned on cases whose labels the
authors can read. If the same cases also give the reported numbers, the
numbers measure tuning, not review skill. The project needs a test split that
nobody tunes on, and a point after which the test split does not change.

## Options considered

- **Split by threat scenario, across both systems.**
- Split by case, at random.
- Split by system: one system for dev, the other for test.

## Rationale

A random split by case puts defects of the same scenario, often at the same
node, in both splits. A split by system leaves one system per split, and the
two systems differ in size and in how many scenarios have scores. A split by
scenario keeps both systems, and scored and open scenarios, in both splits.

## Decisions

- The splits:

  | Split | Scenarios | CVE seeds |
  |---|---|---|
  | dev | `TS-BRK-01`, `TS-BRK-04`, `TS-OTA-02` | CVE-2020-12351, CVE-2020-22283 |
  | test | `TS-BRK-02`, `TS-BRK-03`, `TS-OTA-01`, `TS-OTA-03` | CVE-2022-0847, CVE-2022-2274, CVE-2020-25681 |

  Both dev CVE seeds belong to `bbw`, so CVE-based cases in dev cover one
  system only.

- Operators C6 and U4, once the injector has them, are injected only in
  test. No prompt is tuned on their cases. The rule reviewer already checks
  what C6 breaks, from the methodology alone, so for it these cases are not
  unseen rules, only unseen cases.
- Prompts and rules are changed only on dev results. A failure on test is
  never a reason to change a rule or a prompt.
- Dataset v1 is frozen before the first LLM run on test: the manifest records
  the SHA-256 of every case and label, the baseline is a tag (ADR 0001), and
  the test split is not regenerated after that run. The cross-check
  annotators of the L labels are not reviewers: their runs on test cases
  come before the freeze, and a label the author changes after them gives a
  new build before the first reviewer run on test.
- Target size per split, if enough cases pass validation:

  | Split | C | U | I | Triple | Clean or benign |
  |---|---|---|---|---|---|
  | dev | 16 | 12 | 12 | 4 | 8 |
  | test | 32 | 24 | 24 | 8 | 16 |

  With too few valid cases of a kind, the quota goes down. Dataset v1 sets
  the I quota to the infeasible cases the baseline supports: 8 in dev and
  8 in test. The generated I1 cases, the I2 and I3 template entries and the
  hand patches give no more, because few attack steps have a stated
  condition or excluded path to break. Test had 10 until the cross-check
  moved its two I5 patches to U5. The clean-or-benign quota is set the
  same way, to 3 in dev and 2 in test: the clean case of each system and
  the one benign case the baseline yields (dev, `bbw`). Benign cases are
  limited to one per scenario, and the generator finds a meaning-preserving
  edit in one scenario only, so test has no benign case and test precision
  rests on the clean cases and the defect cases. Near-duplicate
  cases never fill it. A near-duplicate is a second case of the same
  operator on the same field of the same scenario, at another step or row;
  for C7, a second case on the same attack step.
  The clean-or-benign quota includes the one clean case per system that
  every split holds (ADR 0001).

## Consequences

- Each case is a full TARA, so a dev case contains the unchanged text of the
  test scenarios. The test split measures unseen defects in seen documents,
  not review of an unseen system.
- With 24 cases of a kind, one miss moves recall by about 4 percentage points,
  so reports give confidence intervals. With 8 I cases in test, one miss
  moves the I recall by 12.5 points, so I recall is reported only with its
  interval.
- A split holds cases of both systems, so the dataset uses per-case context
  (ADR 0001, dataset layout), and one clean case per system, which gives the
  baseline findings of that system.
- The clean case of a system has the same content in dev and test (only its
  ID differs). Its findings are therefore not held out: tuning a rule or a
  prompt against baseline false positives on dev also tunes them on test.
  Test reports give precision with and without the clean cases.
- B1 was on `AT-BRK-02-B2` at the old baseline `5ed3ae1`, in a test
  scenario. The development baseline `05c511e` fixes it, so the splits are
  generated from `05c511e`.
