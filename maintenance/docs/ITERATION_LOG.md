# Iteration log

## Iteration 0: deterministic synthetic baseline

- Delivered component and vulnerability triage with three decisions and
  evidence.
- Established 12 synthetic labeled cases and configuration isolation.
- Initial result: 12/12 agreement with rule-derived synthetic labels.
- Limitation: labels and data did not exercise real NVD version ranges.

## Iteration 1: reliable Pi/DeepSeek tool use

- Separated actual and example commands and fixed provider resolution.
- Added duplicate-call prevention and response quality gates.
- Final observed result: 3/3 synthetic agent sessions passed.
- Improvement evidence: literal paths, one tool execution, and row-level
  identifier/decision/evidence checks.

## Iteration 2: real NVD applicability

- Added four public-domain NVD snapshots with hashes and manual labels.
- Initial exact-CPE result: 1 `review_required`, 3 `unresolved`.
- Added wildcard product matching, numeric version ranges, version exclusions,
  and existing-TARA conflict review.
- Final result: 4/4 manual-label agreement; 3 `review_required`, 1 `no_review`,
  0 `unresolved`; 3/3 NVD agent sessions passed.
- Main improvement: applicable range-based records no longer remain unresolved,
  and existing references are not blindly suppressed when evidence conflicts.

## Iteration 3: expanded scenarios and TARA review output

### Goals

- Add real unaffected-version, N/A-CPE, and feature-specific vulnerability
  scenarios.
- Expand the NVD set from four to eight records and publish per-case decisions.
- Add an optional TARA review-overlay writer that preserves every original TARA
  field instead of returning only a side-channel maintenance report.
- Verify that removing the overlay from the output exactly reconstructs the
  input TARA; do not invent attack steps or risk ratings.

### Results

- Expanded from 4 to 8 real NVD records. The 8-case evaluation produced 8/8
  agreement with this iteration's manual labels: 6 `review_required`, 2
  `no_review`, and 0 `unresolved`.
- Added real coverage for an unaffected version (CVE-2014-4883), an N/A CPE
  conflict (CVE-2020-22283), and feature-specific Mosquitto preconditions
  (CVE-2024-3935 and CVE-2024-10525).
- DeepSeek/Pi passed 3/8-record sessions with all automatic gates; all three
  responses were manually reviewed.
- Added `--tara-output`. Removing `maintenance_review` from the real generated
  BBW output exactly reconstructed the original TARA JSON. Unit and CLI tests
  also cover mutable-data isolation, identity mismatch, overlay stacking, and
  in-place-write refusal.
- Improvement over the previous deliverable: maintenance decisions can now be
  carried in a complete TARA document while preserving all original analysis.
  The overlay is review evidence, not an invented attack-tree or risk update.

## Iteration 4: correctness audit

### Audit findings

- Range-only inputs were accepted by validation but ignored by matching.
- A version exclusion could hide an unrelated unknown component and incorrectly
  produce `no_review`.
- Valid NVD records without configurations could not reach an unresolved
  decision, and malformed entries could raise an unintended exception.

### Corrections and evidence

- Unified exact/range CPE candidates and blocked negative decisions whenever
  unknown applicability remains.
- Added explicit `applicability_unknown` for NVD records without CPE rules and
  structural validation for NVD vulnerability entries.
- Added four consumer-visible regression tests. The previous 56-test suite did
  not cover these cases; the corrected suite covers them directly.
- Roadmap and the scenario matrix now separate these closed defects from open
  Boolean-configuration, snapshot-update, independent-label, and OpenCTI work.

### Independent reviewer follow-up

A separate read-only reviewer confirmed the first corrections and identified six
additional gaps: flag-plus-exclusion handling, unresolved evidence scoring,
external-ID deduplication, unresolved/punctuated CPE citations, stale Pi
capability text, and incomplete output-overwrite protection. All six were
corrected with focused regression tests. This increased direct decision and
safety coverage without changing the eight-record expected labels.

## Iteration 5: NVD configuration-semantics specification

- Added `docs/specs/nvd-configuration-semantics.md` as a draft implementation
  contract, not an implementation claim.
- Verified the official NVD API 2.0 `config`, `node`, and `cpe_match` schema
  definitions. Corrected the roadmap assumption about child nodes: the current
  official schema has configurations, nodes, and CPE matches, but no `children`.
- Specified three-valued logic, configuration/node operators and negation,
  platform versus vulnerable CPEs, open/closed inventories, evidence ordering,
  decision mapping, malformed-input behavior, and 28 acceptance tests.
- No behavior or metric changed in this documentation-only iteration.

## Iteration 6: PR #9 shared-artifact migration

- Updated all maintenance inputs and reference tests to
  `shared/architecture/bbw/item-definition.json` and
  `shared/reference-tara/bbw/reference-tara.json`.
- Revalidated labels against the current shared TARA, which contains no CVE
  references. The eight-record decisions are now 5 `review_required`, 3
  `no_review`, and 0 `unresolved`; the synthetic example is 3/0/1.
- Preserved existing-CVE and version-conflict coverage with controlled synthetic
  TARA fixtures instead of attributing stale references to the shared TARA.
- Confined Pi-requested report output to `maintenance/` and documented the
  Node.js 22.18 minimum for direct TypeScript runner imports.

## Iteration 7: NVD configuration-semantics implementation

### Delivered

- Replaced flattened NVD extraction with validated, source-indexed
  configurations/nodes/cpeMatch preservation and manifest-backed raw snapshot
  provenance.
- Added deterministic CPE binding, three-valued configuration evaluation,
  affirmative witnesses, disqualified evidence, open/closed inventories, and
  complete configuration evidence while preserving legacy inputs.
- Added `inventory_mode` throughout Python, configuration, both CLIs, evaluation,
  and Pi. Closed mode requires an explicit complete, alias-resolved inventory.
- Added compact Pi output for oversized reports: every recommendation remains
  visible while complete rule/inventory evidence stays in the JSON report.
- Added ADR 0004 and consumer-visible coverage for the specification's 28
  acceptance tests.

### Observed verification on 2026-12-01

- Python: 152 tests passed. Node/Pi runner and extension: 11 tests passed.
- Synthetic evaluation: 12/12 decisions and evidence support, with two
  unresolved cases preserved.
- Real NVD evaluation: 8/8 decisions and evidence support; 5 `review_required`,
  3 `no_review`, and 0 `unresolved`, unchanged from the previous labels.
- Pi synthetic scenario: 3/3 sessions passed. Initial NVD runs exposed a 50 KB
  tool-result truncation that hid six recommendations; after compacting detailed
  evidence while retaining a complete recommendation index, 3/3 NVD sessions
  passed. All three final NVD responses were manually checked for row coverage,
  decisions, and evidence attribution.
- These are deterministic regressions and smoke results, not independent analyst
  validation or proof of broad real-world accuracy.

## Iteration 8: existing-CVE content update detection

### Delivered

- Added `tara-maintenance-nvd-diff` and pure `diff_nvd_snapshots` comparison for
  explicit previous/current raw NVD snapshot pairs with manifest-backed hashes,
  strict provenance, ASCII CVE identity checks, and optional manifest metadata
  consistency validation.
- Compared `lastModified`, status, all CVSS versions, all four CISA fields,
  every language description, and complete configurations using deterministic
  multiset equivalence and separate source/equivalence configuration views.
- Added closed `cve_update` validation, complete before/after evidence, ordered
  Rejected/UNKNOWN/conflict/on-target decision precedence, evaluation support,
  reviewed-TARA preservation, and update-specific Pi compaction.
- Added eight synthetic/derived snapshot pairs, ADR 0005, output-path preflight,
  same-target overlay atomic replacement, write-failure injection, and coverage
  for the specification's 28 acceptance scenarios.

### Observed verification on 2026-12-03

- Python: 231 tests passed. Node/Pi runner and extension: 13 tests passed.
- All eight real-CLI update pairs matched expected classes, ordered changed
  fields, policies, and `final_decision` through `evaluate_changes`. All 16 raw
  files have verified hashes, IDs, modification timestamps, and `published`
  fields. New-overlay permissions honor umask and existing target modes are
  preserved; non-finite numbers are rejected across diff, normalized update,
  evaluation, and maintenance output paths.
- The combined real-CLI smoke detected all six fields, produced
  Rejected-reference `review_required`, preserved complete update evidence, and
  reconstructed the original TARA exactly after removing the overlay.
- Existing offline evaluations remained 12/12 synthetic decisions/evidence with
  two unresolved cases and 8/8 real NVD decisions/evidence with 5
  `review_required`, 3 `no_review`, and 0 `unresolved`.
- DeepSeek/Pi synthetic and NVD scenarios each passed 3/3 final sessions with
  manual response review. Initial NVD runs exposed repeated completed calls and
  one abbreviated CPE; focused prompt/tool-result guidance corrected both
  without changing the quality gates or the general completed-call retry API.
- Independent implementation review found no behavioral blocker/high/medium
  defects; its missing update-overlay acceptance observation was closed with a
  permanent public-API round-trip test.
- The update fixtures are not actual NVD history, independent analyst labels,
  or evidence of broad real-world accuracy. Incremental retrieval and automatic
  history discovery remain separate roadmap items.

## Iteration 9: Minerva container test run

### Delivered

- Added a GPU-free container test job (`experiments/minerva/tests.yaml` and
  `run-tests.sh`) that runs the Python and Node suites on a Minerva compute node
  inside the same image the agent uses; `maintenance/tests` is now part of the
  image.
- Recorded the earlier Minerva agent runs in `experiments/minerva/demo-runs.json`,
  including both failed attempts and their causes.
- Recorded both container test runs in `experiments/minerva/test-runs.json`.

### Observed verification on 2026-12-03

- Image rebuilt from `25f6650` (672 MB) with the test suite included.
- Job 313922 (node `ganymede`, 5 s) completed but did not pass: one Python test
  expected file mode 0644 and observed 0664 under the container umask 002, and
  five Node tests could not create temporary directories because the image root
  is read-only.
- The test job now runs with `--writable-tmpfs` and an explicit `umask 022`.
- Job 313927 (same node, 5 s) passed: Python 231 tests and Node 13 tests, no
  failures.

### GPU context budget

- Job 313942 ran the NVD scenario on `ganymede` with Qwen2.5-14B and a 16k window across the
  default four server slots. The prompt reached 15854 tokens, the model returned
  `stopReason: length` after one output token, and no final assistant response was recorded.
  The deterministic report was still correct: 8 records, 5 `review_required`, 3 `no_review`,
  0 `unresolved`.
- The context size in `job.sh` is per slot. Four slots at 16k require a KV cache that does not
  fit on a 24 GB L4 for a 14B model.
- `job.sh` now takes `MINERVA_PARALLEL` (default `1`) and defaults `MINERVA_CTX_SIZE` to
  `32768`. Job 313948 (`ganymede`, 42 s) passed with one slot and a 32k window: 8/8 decisions,
  `all_passed: true`.

### Open

- The permission test and the Node temporary-directory tests still assume a
  writable working directory and umask 022. The job supplies both conditions;
  making the tests environment-independent is left open.
- No Minerva run of the synthetic agent scenario has been recorded since the
  2026-11-29 failure.

## Iteration 10: KEV, EPSS, and relationship context

### Delivered

- `enrichment.py` loads frozen KEV and EPSS snapshots and applies the
  specification's annotation and single-transition policy. `relationships.py`
  indexes the ATT&CK STIX bundle and builds the `CWE -> CAPEC -> ATT&CK` path
  from versioned tables derived from the official catalogues.
- The CLI, configuration keys, Pi tool schema, and Pi compaction carry the new
  inputs and preserve KEV status, EPSS scores, and relationship counts.
- `experiments/enrichment_ablation.py` runs the four configurations with a shadow
  counterfactual.
- ADR 0006, the specification, dataset manifest, attribution, and coverage
  matrix are updated.

### Observed verification on 2026-12-06

- Real catalogues: 336 CWE-to-CAPEC rows, 177 CAPEC-to-ATT&CK rows, 706 ATT&CK
  techniques indexed (161 revoked or deprecated excluded), KEV 1814 rows.
- Python: 293 tests; Node: 14 tests. Offline evaluations remain 8/8 real NVD and
  12/12 synthetic with unchanged decisions.
- Ablation on the eight records: one KEV transition (CVE-2022-0847 added) that
  is applicable but not referenced, so the trigger does not fire; no decision
  changes across A, B, B+, and C; B/B+ carry zero relationship paths and C
  carries 24; the shadow counterfactual would have flipped two version-excluded
  `no_review` cases to `review_required`.
- Review corrections: separated B/B+ from C, wired KEV and dataset manifests
  into the pipeline, split raw and derived-table hashes in evidence, stopped
  KEV additions from overriding rejection transitions, corrected rationale
  classes for new CVEs/content updates/legacy conflicts/component unknowns,
  counted individual missing technique edges, and added the fetch/build scripts.

### Minerva enrichment run

- Slurm job 318166 ran the deterministic reviewer with every enrichment input
  inside the rebuilt image on a compute node without a GPU: summary 8/5/3/0,
  `priority_order` with eight records, 24 relationship paths, self-check passed.
- The image grew from 672 MB to 799 MB because the gitignored enrichment sources
  are copied from the working tree at build time.

### Open

- The previous KEV snapshot is a reconstruction from `dateAdded`, not a captured
  historical catalogue.
- Enrichment annotates supplied changes only; it does not discover CVEs absent
  from the change set.
- OpenCTI remains out of scope (ADR 0006).

## Iteration 11: evaluation-driven rule changes

### Delivered

- Set A (38 cases) has a blind pack, two independent model annotation runs
  (agreement 36/38, Cohen's kappa 0.904; historical bootstrap 95% CI
  0.745-1.000, regenerated audit CI 0.750-1.000), and an adjudicated reference.
  Set B (32 cases) has one model annotation and no adjudicated reference; it is
  a holdout for finding 0001 and descriptive for finding 0002.
- Rule change 1 (finding 0001): a rule whose CPE version is the N/A marker `-`
  no longer evaluates as a negative match. It was producing a silent `no_review`
  on insufficient information and a spurious conflict review on a referenced
  record.
- Rule change 2 (finding 0002): absence from the inventory is now decided by a
  declaration in the item definition (`software_inventory.authoritative_parts`)
  rather than by a global mode. Open and closed inventory are the two ends of
  that declaration.

### Observed verification on 2026-12-13; audit amendment 2026-12-16

- Set A historical pre-fix result (38 cases): recall 17/17, FPR 5/19 under the
  old abstention-as-TN denominator, structural evidence support 1.00, and 3
  abstentions. The amendment preserves historical metrics/per-case decisions
  (only agreement paths were normalised) and reports current-code results
  separately under `results-postfix/`.
- Set A current-code post-fix: recall 17/17 (Wilson 95% CI 0.816-1.000),
  FPR 5/17=0.294 with abstentions excluded from TN, structural evidence 22/22,
  and 4 abstentions. Both reports are byte-identical; the semantic audit remains
  pending human review.
- Set B single-annotation descriptive stages: historical pre-fix 9
  abstentions/12 errors; post-fix 10/11; authority-declaration model stage 4/5.
  Corrected FPR is 3/10 post-fix and 3/16 in the model stage. S3 abstentions
  were 5 -> 0 after the authority declaration (not 6 -> 0).
- Tracked eight-record evaluation: 8/8 with 5 `review_required`, 2 `no_review`,
  and 1 `unresolved`; the N/A-version label was corrected with the rule.
- 348 Python tests and 14 Node tests pass in the 2026-12-16 audit run.

### Open

- The shared reference item definition does not yet declare
  `authoritative_parts`; the evaluation uses a disclosed derived copy.
- Rules were changed after Set B was scored, so the Set B model run is
  descriptive rather than confirmatory.
- Historical model IDs, prompt hashes, temperatures, annotation dates, and a
  pre-output seal were not recorded. New post-fix seals are not backdated.
- Ten-case semantic evidence review requires a named human reviewer; generated
  audit rows remain pending until that review is completed.
- A confirmatory finding-0002 result requires a new set that was not used to
  design `authoritative_parts`.
- Set A has only two S4 cases; Set B has no S2/S6 cases and only seven S1
  cases. The protocol target ranges are not fully covered.

## Iteration 12: second-TARA evaluation (ota-adas)

### Delivered

- Generalized `build_evaluation_set.py` with an `ota-adas` profile: CVE
  identifiers referenced by the TARA are derived from its text, S1/S3/S4 are
  sampled round-robin across the ota-adas inventory products, TARA-referenced
  and applicable KEV records are forced into the set, and S5 uses ota-adas
  component-change recipes anchored to declared item-definition values.
- Built and froze `datasets/evaluation-ota-adas/` (41 cases: S1 10, S2 1,
  S3 10, S4 6, S5 13, S6 1; all protocol target ranges met; S2 is
  CVE-2020-25681, S6 is CVE-2023-44487) and its blind pack.
- Two independent blind model annotation runs (subagents) agreed on all 41
  decisions (kappa 1.0); two reason-class-only differences were adjudicated to
  `component_unknown`. A pilot run using only the pack README applied a
  different convention and was not used. The analyst prompt is recorded in
  `annotation-prompt.txt`; model identifier and temperature are missing.
- Sealed and scored with `run_evaluation.py`; reports are byte-identical;
  structural evidence support 19/19. `results/evidence-review.json` still has
  ten `pending_human_review` rows.

### Observed on 2026-12-23

- Overall (41 cases): recall 16/17 (0.941, Wilson 0.730-0.990), strict recall
  16/18 (0.889), FPR 3/10 (0.300, 0.108-0.603), unresolved 14/41 (0.341).
- Per stratum: S1 recall 1.0 (strict 0.9; EV-037 abstained); S2 0/1 miss
  (EV-032: the existing-reference policy returns `no_review`); S3 5 `no_review`
  and 5 abstentions; S4 1 correct `undecidable` agreement and 5 abstentions;
  S5 recall 1.0, FPR 3/5 (EV-007, EV-013, EV-041 are component changes on facts
  the TARA does not depend on), 2 unknown-component abstentions; S6 1/1.
- 353 Python tests and 14 Node tests pass.

### Open

- Set C is a model annotation, not a human analyst annotation; the ten-case
  semantic evidence review is pending.
- Five S4 records have non-numeric bounds the annotators resolved as excluded;
  the tool abstains on them and on platform-absence records from the open
  inventory, which drives the 14/41 unresolved rate.
- The S2 miss and the three S5 false alarms are policy questions
  (existing-reference handling; component-change over-reporting).
- The results manifest was produced with a dirty working tree because the
  branch was not yet committed when scored.
