# Maintenance evaluation protocol

Status: Draft

Date: 2026-12-13

## 1. Purpose and pre-registration

This protocol fixes the evaluation **before** any tool output is inspected. The
primary configuration is the reviewer without enrichment. The enriched
configuration is reported as a secondary result. Metric definitions, strata, and
the case set are frozen by hash in `experiments/datasets/evaluation/manifest.json`.

Changing the case set or the metric definitions after seeing results invalidates
the evaluation; any later change MUST be reported as a second experiment.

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

Build and rebuild:

```bash
.venv/bin/python experiments/evaluation/build_evaluation_set.py
.venv/bin/python experiments/evaluation/build_annotation_pack.py
```

The first command fetches NVD records, classifies them, writes `cases.json`,
`changes.json`, `raw/`, and `manifest.json`. The second writes the blind
annotation pack and the opaque-identifier mapping.

## 3. Annotation

The pack in `experiments/datasets/evaluation/annotation-pack/` contains the
annotation sheet, the two context artifacts, and instructions. Case identifiers
are opaque (`EV-###`); the mapping to strata lives outside the pack in
`annotation-mapping.json`.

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
   pinned configuration, and record both sheets.
2. Human spot-check at least ten cases and report agreement with the model
   labels; disagreements are evidence about the model, not about the tool.

### 3.3 Sealing

Before any tool output is produced, compute and record the SHA-256 of both
completed sheets in `labels/seal.json` together with the timestamps. The seal is
auditable evidence that annotation preceded review of the results.

## 4. Adjudication

Disagreements on `decision` are discussed and resolved into
`reference.json`, which records for each case the final decision, whether it was
adjudicated, and a one-sentence rationale. The number of adjudicated cases and
the stratum distribution of disagreements MUST be reported.

Cohen's kappa is computed on the three-class decision along with raw agreement
and the confusion matrix. With roughly forty cases, report a bootstrap interval,
not only the point estimate.

## 5. Running the reviewer

- Freeze the tool commit SHA and the configuration in `results/manifest.json`.
- Run the primary configuration on `changes.json`.
- Run it a second time and require byte-identical output.
- Run the enriched configuration separately; it is not the primary result.

## 6. Metrics

| Metric | Definition |
| --- | --- |
| Detection recall | TP / (TP + FN) over reference `review_required` |
| False-positive rate | FP / (FP + TN) over reference `no_review` |
| Strict recall | As detection recall, but a prediction of `unresolved` on a reference `review_required` case counts as FN |
| Evidence support | Share of predicted `review_required` findings whose evidence passes the structural check; plus a manual semantic spot-check of ten findings |
| Unresolved | Count and share of `unresolved` predictions, and the subset where the reference was decidable |

Every metric MUST also be reported **per stratum**. Case counts and the
confusion matrix are reported alongside the rates; with this sample size a rate
without its count is not interpretable.

## 7. Per-case reporting

`results/per-case.md` lists every case with: case id, stratum, reference
decision, tool decision, error type, evidence status, and note. Error types are
`miss`, `false_alarm`, `wrong_resolution`, and `none`.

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
  raw/                          frozen NVD records
  manifest.json                 hashes of artifacts and strata counts
  annotation-mapping.json       opaque id to case mapping
  annotation-pack/              blind pack handed to annotators
  labels/<annotator>-a.json     first run
  labels/<annotator>-b.json     second run
  labels/seal.json              hashes and timestamps
  reference.json                adjudicated reference report
  results/report.json           frozen tool output
  results/metrics.json
  results/per-case.md
```
