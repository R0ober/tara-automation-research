# Maintenance evaluation protocol

Status: Active; scoring and audit amendment 2026-12-16

Date: 2026-12-13; amended 2026-12-16

## 1. Purpose and pre-registration

This protocol fixes the evaluation **before** any tool output is inspected. The
primary configuration is the reviewer without enrichment. The enriched
configuration is reported as a secondary result. Metric definitions, strata, and
the case set are frozen by hash in `experiments/datasets/evaluation/manifest.json`.

Changing the case set or the metric definitions after seeing results invalidates
the evaluation; any later change MUST be reported as a second experiment. Set A
`results/` therefore remains the historical pre-fix experiment. The corrected
scorer and current reviewer write to a separate post-fix output directory. Set B
is a holdout only for finding 0001; it is descriptive for finding 0002 and uses
a single model annotation without an adjudicated reference.

## 2. Case set

The set targets 30-50 cases across six strata:

| Stratum | Definition | Target |
| --- | --- | --- |
| S1 | Real NVD record, applicable to an installed version, not referenced by the TARA | 8-12 |
| S2 | Real NVD record referenced by the TARA | 1-3 |
| S3 | Real NVD record whose product rules exclude every installed version | 8-10 |
| S4 | Real NVD record whose applicability cannot be established (no configuration, `-` version, non-numeric comparison) | 3-6 |
| S5 | Component change derived from the reference architecture | 10-14 |
| S6 | Real NVD record that entered KEV after the reconstructed previous snapshot | 1-3 |

Stratum assignment uses a standalone CPE/version check implemented in
`experiments/evaluation/build_evaluation_set.py`; it MUST NOT call the reviewer
under test.

Build into a new, empty directory and then build its annotation pack:

```bash
.venv/bin/python experiments/evaluation/build_evaluation_set.py \
  --output experiments/datasets/evaluation-new
.venv/bin/python experiments/evaluation/build_annotation_pack.py \
  --dataset experiments/datasets/evaluation-new
```

The first command fetches NVD records, classifies them, writes `cases.json`,
`changes.json`, `raw/`, and `manifest.json`. Derived inputs have separate
`derived/` snapshots and hashes; the original raw record is never rewritten.
The builder refuses to overwrite a non-empty dataset. The second command writes
the blind annotation pack and opaque-identifier mapping, removes provenance and
scenario hints, and refuses to delete or overwrite non-generated files.

## 3. Annotation

The pack in `experiments/datasets/evaluation/annotation-pack/` contains the
annotation sheet, the two context artifacts, and instructions. Case identifiers
are opaque (`EV-###`); the mapping to strata lives outside the pack in
`annotation-mapping.json`.

Completed sheets use `{pack_version, cases}`. Convert each one with
`experiments/evaluation/annotation_sheet.py convert` before `seal`; the sealing
input is the resulting `{labels}` document. `migrate` applies existing labels to
a rebuilt pack without retaining stale change records.

### 3.1 Decision values

- `review_required`: the change makes a TARA element outdated or unjustified.
- `no_review`: no revision is required.
- `undecidable`: the artifacts do not establish applicability; do not guess.

### 3.2 Annotator independence

Two independent annotation runs are required. **If the annotator is a language
model rather than a human analyst, this MUST be stated in the report**, together
with the model identifier, prompt hash, temperature, and the date. Kappa between
two model runs measures model self-consistency, not expert agreement.

Recommended procedure:

1. Run the annotator twice in separate sessions with the same sheet and the same
   pinned configuration, and record both sheets under `labels/`.
2. Human spot-check at least ten cases and report agreement with the model
   labels; disagreements are evidence about the model, not about the tool.

The historical Set A/B label files do not contain recoverable model IDs, prompt
hashes, temperatures, or annotation dates. New audit products mark these fields
as missing rather than inventing them. Automatically generated semantic-review
rows remain `pending_human_review` until a named reviewer completes them.


## 4. Adjudication

Disagreements on `decision` are discussed and resolved into
`reference.json`, which records for each case the final decision, whether it was
adjudicated, and a one-sentence rationale. The number of adjudicated cases and
the stratum distribution of disagreements MUST be reported.

Cohen's kappa is computed on the three-class decision along with raw agreement
and the confusion matrix. With roughly forty cases, report a bootstrap interval,
not only the point estimate.

### 4.1 Sealing

After adjudication, run `experiments/evaluation/run_evaluation.py seal` with the
converted label files and `--reference labels/reference.json`. The reference
case IDs must exactly match the annotation case IDs. Before any tool output is
produced, record the SHA-256 of the label files **and reference** in
`labels/seal.json` together with the actual sealing time. A post-fix seal proves
only that those exact inputs preceded that run; it does not backdate or repair
the historical pre-fix audit chain.

## 5. Running the reviewer

- Freeze the tool commit SHA, dirty-worktree state, source/configuration hashes,
  and annotation metadata in `<output-directory>/manifest.json`.
- Run the primary configuration on `changes.json` through
  `experiments/evaluation/run_evaluation.py run`.
- Run it a second time and require byte-identical `report.json` and
  `report-second.json`.
- Run the enriched configuration separately; it is not the primary result.
- Verify the dataset, raw/derived snapshot, label, reference, and seal hashes
  before scoring; reject an output directory that already contains files.

## 6. Metrics

| Metric | Definition |
| --- | --- |
| Detection recall | TP / (TP + FN) over reference `review_required` |
| False-positive rate | FP / (FP + TN) over reference `no_review`; abstentions are neither TN nor in the denominator |
| Strict recall | As detection recall, but a prediction of `unresolved` on a reference `review_required` case counts as FN |
| Evidence support | Share of all predicted `review_required` findings whose evidence passes the structural check, including false alarms; plus a manual semantic spot-check of ten findings |
| Unresolved | Count and share of all `unresolved` predictions, including correct `undecidable -> undecidable` agreements; also report the subset where the reference was decidable |

Every metric MUST also be reported **per stratum**. Regression records shared
with `datasets/nvd-bbw/` and new records are additionally scored as separate
sample groups. Case counts and the confusion matrix are reported alongside the
rates. Recall, FPR, and evidence support include 95% Wilson score intervals;
bootstrap intervals are retained for resampling diagnostics.

## 7. Per-case reporting

`<output-directory>/per-case.md` lists every case with: case id, stratum, reference
decision, tool decision, error type, abstention, evidence status, and note.
Error types are `miss`, `false_alarm`, `wrong_resolution`, and `none`.

## 8. Threats to validity

- A model annotator is not an independent expert; the labels inherit its biases.
- Strata are built from a small product inventory; results do not generalise to
  other architectures.
- The previous KEV snapshot is a reconstruction, so S6 exercises a synthetic
  transition.
- Forty cases support descriptive statistics, not significance claims about
  small differences.

## 9. Deliverables

```text
experiments/datasets/evaluation/
  cases.json                    frozen case list with strata
  changes.json                  frozen change document
  raw/                          frozen original NVD records
  derived/                      frozen derived annotation inputs, when used
  manifest.json                 hashes of artifacts and strata counts
  annotation-mapping.json       opaque id to case mapping
  annotation-pack/              blind pack handed to annotators
  labels/annotation-sheet.labelled.json  completed annotation record
  labels/labels-model-a.json    first converted model annotation run
  labels/labels-model-b.json    second converted model annotation run
  labels/reference.json         adjudicated reference report
  labels/seal.json              hashes and actual sealing timestamps
  labels/agreement.json         generated agreement analysis
  results/metrics.json          historical pre-fix metrics
  results/per-case.md           historical pre-fix per-case output
  results/agreement.json        historical agreement with relocatable paths
  results-postfix/report.json
  results-postfix/report-second.json
  results-postfix/manifest.json
  results-postfix/metrics.json
  results-postfix/per-case.md
  results-postfix/agreement.json
  results-postfix/evidence-review.json
```

Agreement `adjudicated_count` covers every reference case marked adjudicated,
including reason-class-only adjudications; `disagreements` contains only decision
disagreements. Dataset manifest input paths use `path_base: dataset`, so
`manifest.json` means `experiments/datasets/evaluation/manifest.json`.
