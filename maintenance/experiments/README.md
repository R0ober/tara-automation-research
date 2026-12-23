# Maintenance experiments

## Scope and data classification

The tracked experiments include synthetic smoke cases and a small set of real
NVD snapshots for the BBW reference case. Neither is an independent benchmark
or evidence of broad real-world performance. Local model events, generated
reports, credentials, and working data remain under ignored `output/`, `data/`,
and `.env` paths. Selected raw NVD records are tracked with their public-domain
provenance; see the NVD notice below.

Reference artifacts:

- TARA: `TARA-AUTO-BBW-01`, version `1.0.1`, item `AUTO-BBW-01`.
- Architecture and TARA files: the paths in `config/maintenance.example.json`.
- Code revision: use the Git commit that contains this document and the selected
  experiment code. Record `git rev-parse HEAD` with any copied results.

## Labeled rule-baseline experiment

`datasets/synthetic-maintenance.json` contains 12 labeled cases: 8 expected
`review_required`, 2 expected `no_review`, and 2 expected `unresolved`. Cases
cover component and exact-CPE matching, existing CVEs, mixed known/unknown
identifiers, component changes, and identical states.

Run:

```bash
.venv/bin/tara-maintenance-evaluate \
  --config config/maintenance.example.json \
  --dataset experiments/datasets/synthetic-maintenance.json \
  --output output/synthetic-baseline-evaluation.json
```

Metric definitions:

- `decision_accuracy`: exact decision agreement over all cases.
- `detection_recall`: `TP / (TP + FN)` over expected `review_required` cases;
  unresolved predictions are reported separately.
- `false_positive_rate`: `FP / (FP + TN)` over expected `no_review` cases;
  unresolved predictions are reported separately.
- `evidence_support_rate`: fraction with the required source and structural
  evidence for the predicted decision. This is an automatic structural proxy,
  not a substitute for analyst review of semantic evidence quality.
- `unresolved`: number of predictions labeled unresolved, regardless of the
  expected class. Per-case results preserve the expected/actual confusion.

Observed result on 2026-11-20 with Python 3.14.10:

| Total | Correct | Accuracy | Detection recall | False-positive rate | Evidence support | Unresolved |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 12 | 12 | 1.0 | 1.0 | 0.0 | 1.0 | 2 |

These values demonstrate agreement with the rule-derived labels only.

## Real NVD snapshot experiment

`datasets/nvd-bbw/` contains eight raw NVD API 2.0 responses: CVE-2020-12351,
CVE-2022-0847, CVE-2021-34434, CVE-2020-22284, CVE-2014-4883,
CVE-2020-22283, CVE-2024-3935, and CVE-2024-10525. `manifest.json` records
source URLs, timestamps, and SHA-256 hashes. `changes.json` is the converted
input and `labels.json` records this iteration's manual review. Labels are not
independent.

**NVD notice:** This product uses data from the NVD API but is not endorsed or
certified by the NVD. NIST publications are in the public domain under Title
17 U.S.C.

Refresh selected snapshots (network access, sequential requests, six-second
default delay):

```bash
.venv/bin/python experiments/nvd_fetch.py \
  --output-directory experiments/datasets/nvd-bbw \
  CVE-2020-12351 CVE-2022-0847 CVE-2021-34434 CVE-2020-22284 \
  CVE-2014-4883 CVE-2020-22283 CVE-2024-3935 CVE-2024-10525
```

Convert and evaluate entirely offline:

```bash
.venv/bin/tara-maintenance-nvd \
  --manifest experiments/datasets/nvd-bbw/manifest.json \
  experiments/datasets/nvd-bbw/CVE-*.json \
  --output experiments/datasets/nvd-bbw/changes.json

.venv/bin/tara-maintenance-evaluate \
  --config config/maintenance.example.json \
  --dataset experiments/datasets/nvd-bbw/labels.json \
  --changes experiments/datasets/nvd-bbw/changes.json \
  --output output/nvd-expanded-evaluation.json
```

The initial exact-CPE-only run produced 1 `review_required` and 3 `unresolved`.
After full configuration evaluation and the finding-0001 label correction, the
reproduced result on 2026-12-16 is:

| Total | Correct | Accuracy | Detection recall | False-positive rate | Evidence support | Unresolved |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | 8 | 1.0 | 1.0 | 0.0 | 1.0 | 1 |

The current TARA contains no CVE references. CVE-2020-12351 uses its supplied
version-exclusion evidence without an existing-reference conflict. CVE-2020-22283
carries only the N/A version marker, which cannot establish applicability, so it
is reported as `unresolved` (finding 0001). This does not claim that the whole
item is unaffected.

The current decisions are 5 `review_required`, 2 `no_review`, and 1
`unresolved`. The feature-specific records trigger review of their stated
preconditions, not automatic exploit confirmation.

## Synthetic NVD snapshot-update experiment

`datasets/nvd-updates/` contains eight explicitly synthetic/derived pairs for
no monitored change, metadata-only, status, CVSS, CISA, descriptions,
configurations, and all six fields combined. `manifest.json` records raw hashes
and provenance. These pairs are not actual NVD history or independent labels.

Run the combined pair through the real diff CLI:

```bash
.venv/bin/tara-maintenance-nvd-diff \
  --previous experiments/datasets/nvd-updates/combined/previous.json \
  --previous-manifest experiments/datasets/nvd-updates/manifest.json \
  --current experiments/datasets/nvd-updates/combined/current.json \
  --current-manifest experiments/datasets/nvd-updates/manifest.json \
  --output output/nvd-update-changes.json
```

Observed verification on 2026-12-03: all eight pairs matched their expected
`change_class`, ordered changed fields, policies, and `final_decision` through the
public diff API plus `evaluate_changes`; all 16 raw hashes and required metadata
were verified. The combined pair also passed the real diff-to-maintenance CLI
path with all six changed fields, Rejected-reference review, complete update
evidence, and exact TARA overlay round-trip.
Closed-validator, manifest, output-failure, and Pi compaction acceptance cases
run in the Python and Node suites.

## DeepSeek + Pi agent experiment

Local `.env` configuration uses an explicit provider to avoid ambiguous model
resolution:

```bash
export TARA_MAINTENANCE_PROVIDER="deepseek"
export TARA_MAINTENANCE_MODEL="deepseek-flash"
export DEEPSEEK_API_KEY="local-secret-only"
```

Never commit the real key. `scripts/pi.sh` loads these values and selects Pi
1.5.2. Run independent synthetic or real-NVD sessions:

```bash
.venv/bin/python experiments/pi_smoke.py --scenario synthetic --runs 3
.venv/bin/python experiments/pi_smoke.py --scenario nvd --runs 3
```

The scenarios invoke `/tara-maintenance-example` or
`/tara-maintenance-nvd-example` with literal tracked paths.
`/tara-maintenance` is a separate command for the actual ignored local change
set. Generated event streams, responses, and summaries are written under
ignored `output/pi-example-experiment/` or `output/pi-nvd-experiment/`.

Agent quality gates check:

- exactly one completed `tara_maintenance` execution with the required paths;
- the scenario-specific report summary;
- one final-response row per change, with its own subject and decision;
- no questioned/corrected CVE identifiers;
- complete, supported CPE evidence and no false CPE-matching claims;
- no unsupported output-truncation claims.

The extension blocks only duplicate in-flight calls with identical canonical
paths in one Pi session. Completed calls, different inputs, and retries after
failure remain available.

### Iteration record

| Observed failure | Correction | Regression coverage |
| --- | --- | --- |
| Unresolved or punctuated CPE citations were unsupported | Include unresolved evidence and strip sentence punctuation | CPE regression fixtures |
| Model ID resolved to the wrong provider | Explicit provider and catalog model ID | Live DeepSeek call |
| Conditional prompt arguments selected local empty data | Separate actual and example commands | Literal tool-argument gate |
| Model repeated an identical tool call | In-flight invocation guard | Concurrent and repeat-call extension tests |
| CVE editorial self-correction appeared | Constrained table and identifier rules | Questioned-CVE gate |
| Unsupported truncation descriptions appeared | Return explicit report path and constrain wording | Truncation-claim gate |
| CPE wildcards were omitted | Require complete CPE evidence | CPE-membership gate |
| Component matching was described as CPE matching | Simplified `matched_by` and row-specific checks | False-CPE-claim gate |
| NVD gate rejected valid wildcard range CPEs | Include matched and excluded rule evidence in the CPE allowlist | Range-CPE gate test |
| Completed identical calls reran after compacted output | Tell the agent to answer from the completed result and rerun only for an explicit user request or changed inputs | Final live NVD sessions; invocation guard semantics unchanged |
| A response abbreviated a CPE with an ellipsis | Prefer concise range evidence and require verbatim complete CPE strings | Existing CPE gate plus final live NVD sessions |

Final observed synthetic run on 2026-12-03: **3/3 sessions passed all gates**,
with manual review of all three responses. Separately, the actual
`/tara-maintenance` command was observed on 2026-12-01 to complete one
model-driven tool call and report the configured empty set without substituting
example data.

Final observed NVD run on 2026-12-03: **3/3 sessions passed all gates**, with
manual review of all three responses. Initial runs exposed unnecessary repeated
calls after compaction and one abbreviated CPE; prompt/tool-result guidance was
corrected without weakening the gates. Oversized detailed evidence is compacted
without dropping any recommendation, and the complete JSON report remains
authoritative.

## Expanded evaluation sets A/B

`datasets/evaluation/` (Set A, 38 cases) and `datasets/evaluation-b/` (Set B,
32 cases) contain stratified NVD and component changes, blind annotation packs,
opaque mappings, and hash-locked original snapshots. Identifiers are set-local:
always qualify them as `A:EV-###` or `B:EV-###`.
Coverage does not meet every protocol target: Set A has only two S4 cases;
Set B has seven S1 cases and no S2 or S6 cases. These are descriptive coverage
limits, not silently satisfied quotas.

Set A `results/` retains the historical pre-fix metrics and decisions; only its
agreement label paths were normalised for relocation. Its current-code audit is
`results-postfix/`. Set B's historical `results-postfix/` is retained, but the
sealed current-code tables below come from `results-audit-postfix/` and
`results-audit-model/`; the latter uses `architecture-declared.json`. Set B is
a holdout for finding 0001 only. Its results informed finding 0002, so that part
is descriptive. Set B has one model annotation and no adjudicated reference;
all of its metrics are exploratory.

Observed on 2026-12-16 (Wilson 95% intervals in brackets):

| Experiment | Recall | FPR | Structural evidence | Unresolved |
| --- | ---: | ---: | ---: | ---: |
| Set A post-fix, adjudicated reference | 17/17 [0.816, 1] | 5/17 [0.133, 0.531] | 22/22 [0.851, 1] | 4 |
| Set B post-fix, single model label | 12/12 [0.758, 1] | 3/10 [0.108, 0.603] | 15/15 [0.796, 1] | 10 |
| Set B authority declaration, single model label | 12/12 [0.758, 1] | 3/16 [0.066, 0.430] | 15/15 [0.796, 1] | 4 |

Regression/new breakdown (all groups have recall 1.0):

| Experiment | Group | Cases | FPR | Unresolved |
| --- | --- | ---: | ---: | ---: |
| Set A post-fix | regression | 4 | n/a: no negative reference cases | 1 |
| Set A post-fix | new | 34 | 0.294 | 3 |
| Set B post-fix | regression | 3 | 0.0 | 0 |
| Set B post-fix | new | 29 | 0.333 | 10 |
| Set B authority declaration | regression | 3 | 0.0 | 0 |
| Set B authority declaration | new | 29 | 0.2 | 4 |


Seal labels before each new run, then execute the reviewer twice and score both
regression and new samples separately. These are the original Set A invocations:

```bash
.venv/bin/python experiments/evaluation/run_evaluation.py seal \
  --dataset experiments/datasets/evaluation \
  --labels-a experiments/datasets/evaluation/labels/labels-model-a.json \
  --labels-b experiments/datasets/evaluation/labels/labels-model-b.json \
  --reference experiments/datasets/evaluation/labels/reference.json \
  --sealed-by 'post-fix audit'

.venv/bin/python experiments/evaluation/run_evaluation.py run \
  --dataset experiments/datasets/evaluation \
  --config config/maintenance.example.json \
  --regression-changes experiments/datasets/nvd-bbw/changes.json \
  --output-directory experiments/datasets/evaluation/results-postfix
```

Set B explicitly seals its single model label as the descriptive reference and
runs both architecture configurations:

```bash
.venv/bin/python experiments/evaluation/run_evaluation.py seal \
  --dataset experiments/datasets/evaluation-b \
  --labels-a experiments/datasets/evaluation-b/labels/labels-model-b.json \
  --reference experiments/datasets/evaluation-b/labels/labels-model-b.json \
  --sealed-by 'single-annotation descriptive audit'

.venv/bin/python experiments/evaluation/run_evaluation.py run \
  --dataset experiments/datasets/evaluation-b \
  --config config/maintenance.example.json \
  --regression-changes experiments/datasets/nvd-bbw/changes.json \
  --output-directory experiments/datasets/evaluation-b/results-audit-postfix

.venv/bin/python experiments/evaluation/run_evaluation.py run \
  --dataset experiments/datasets/evaluation-b \
  --config config/maintenance.example.json \
  --architecture experiments/datasets/evaluation-b/architecture-declared.json \
  --regression-changes experiments/datasets/nvd-bbw/changes.json \
  --output-directory experiments/datasets/evaluation-b/results-audit-model
```

The run refuses incomplete, duplicate, unknown, or stale-sealed inputs and
requires byte-identical reports. `manifest.json` records the commit, dirty-tree
state, source/configuration/input/output hashes, and available annotation
metadata. Historical model ID, prompt hash, temperature, and annotation date
are unavailable and remain explicitly missing. `evidence-review.json` contains
ten deterministic structural-audit rows; semantic fields remain pending until
completed by a named human reviewer.

`labels/annotation-sheet.labelled.json` is a separate completed annotation
record. Relative to `labels-model-b.json`, only 11 note strings differ. Relative
to `labels-model-a.json`, decisions differ on EV-020/EV-022, reason classes on
EV-021/EV-037, affected elements on EV-020/EV-022, 13 confidences and all 38
notes. Its historical provenance is not recorded; conversion does not reproduce
either sealed model-label file byte-for-byte.

For variant-B datasets, `raw/` is the original NVD input and `derived/` is the
exact transformed annotation input. The builder and sealed Set B data both
retain historical range fields; these cases are disclosed as mixed
unknown-version/range scenarios rather than isolated unknown-version cases.
Rebuild Set B's pack with `build_annotation_pack.py --annotation-mode single`;
Set A uses the default `dual` mode. New conversion outputs must use new
filenames because the converter refuses to overwrite sealed labels.

Historical evaluation reports retain null `source_snapshot` fields because the
original builder did not attach NVD API provenance. Traceability for these runs
is through hashed `changes.json`, raw/derived manifest records, and report input
hashes; the null fields are not presented as complete snapshot provenance.

### Second-TARA set (ota-adas, Set C)

`datasets/evaluation-ota-adas/` (41 cases) evaluates the reviewer against the
ota-adas reference TARA and item definition instead of BBW. It was built with
the `ota-adas` profile of `build_evaluation_set.py` and frozen before any tool
output; the blind pack and `annotation-mapping.json` follow the Set A layout
(dual annotation). Strata: S1 10, S2 1, S3 10, S4 6, S5 13, S6 1, so all six
protocol target ranges are met. S2 is `CVE-2020-25681`, which the ota-adas
TARA names against dnsmasq 2.82; S6 is `CVE-2023-44487`.

Two independent blind model annotation runs used the analyst prompt recorded in
`annotation-prompt.txt`; both runs (subagents of the same model) agreed on all
41 decisions (raw agreement 1.0, Cohen's kappa 1.0) and differed only on the
reason class of the two unknown-component cases (EV-020, EV-038), adjudicated
to `component_unknown` in `labels/reference.json`. A pilot run driven only by
the pack README applied a different convention (several applicable CVEs as
`no_review`) and was not used. The labels are a model annotation, not a human
analyst; model identifier and temperature were not available and are recorded
as missing. `run_evaluation.py seal`/`run` produced byte-identical reports.

Observed on 2026-12-23 (Wilson 95% intervals in brackets):

| Experiment | Recall | FPR | Structural evidence | Unresolved |
| --- | ---: | ---: | ---: | ---: |
| Set C overall | 16/17 [0.730, 0.990] | 3/10 [0.108, 0.603] | 19/19 [0.832, 1] | 14/41 |
| Set C strict recall | 16/18 = 0.889 | - | - | - |

| Stratum | Cases | Tool outcome | Notes |
| --- | ---: | --- | --- |
| S1 | 10 | 9 review_required, 1 unresolved | Recall 1.0 (strict 0.9); EV-037 abstained (platform criteria). |
| S2 | 1 | 1 no_review | Miss: the engine treats an existing reference as no_review; the reference says review_required. |
| S3 | 10 | 5 no_review, 5 unresolved | FPR 0.0; excluded versions with nonnumeric bounds or platform criteria abstain. |
| S4 | 6 | 6 unresolved | EV-019 is a correct undecidable agreement; the other five are abstained negatives (non-numeric bounds were resolvable by the annotator). |
| S5 | 13 | 6 review_required, 3 false alarms, 2 no_review, 2 unresolved | Recall 1.0, FPR 3/5; false alarms: nginx version, VLAN isolation, kernel version. |
| S6 | 1 | 1 review_required | - |

## Remaining validity limits

- Three successful sessions are a smoke result, not a statistical guarantee of
  stable model wording.
- Set A labels came from two model runs, not independent experts; Set B has a
  single model label. Historical annotation metadata is incomplete, and the
  ten-case semantic evidence audit remains pending until human review.
- NVD ingestion, numeric CPE ranges, Boolean configuration semantics, and
  explicit-pair content update detection are covered. Full CPE 2.3 attribute
  matching, new attack-chain reasoning, and risk recalculation remain
  unevaluated.
- Model responses remain explanatory views of the JSON report. The deterministic
  report is authoritative.
- Set C labels are a model annotation by subagents, not independent experts. Its
  S4 stratum includes five records whose non-numeric version bounds the
  annotators could resolve as excluded, so only EV-019 is undecidable in the
  reference. Its results manifest was produced with an uncommitted working tree
  (`working_tree_dirty: true`).

## Enrichment datasets

`datasets/enrichment/` holds the frozen sources used by the opt-in enrichment
layer, with `manifest.json` recording artifact, source, `retrieved_at`, size,
`sha256`, and the source version or score date where applicable:

| Artifact | Path | Tracked |
| --- | --- | --- |
| CISA KEV (current) | `kev.csv` | yes |
| CISA KEV (documented synthetic previous) | `kev.previous.csv` | yes |
| EPSS scores | `raw/epss_scores-current.csv.gz` | no; regenerate and verify by hash |
| ATT&CK enterprise STIX | `raw/enterprise-attack.json` | no; regenerate and verify by hash |
| CWE catalogue | `raw/cwec_latest.xml.zip` | no; regenerate and verify by hash |
| CAPEC catalogue | `raw/capec_latest.xml` | no; regenerate and verify by hash |
| CWE to CAPEC table | `tables/cwe_capec.json` | yes, derived |
| CAPEC to ATT&CK table | `tables/capec_attack.json` | yes, derived |

`kev.manifest.json` declares the current catalogue complete;
`kev.previous.manifest.json` declares the previous catalogue a synthetic
reconstruction. The loader refuses an undeclared filtered snapshot. Regenerate
the raw downloads and both manifests with:

```bash
.venv/bin/python experiments/enrichment_fetch.py \
  --output-directory experiments/datasets/enrichment
.venv/bin/python experiments/enrichment_fetch.py --check \
  --output-directory experiments/datasets/enrichment
```

The previous KEV snapshot is derived with:

```bash
python3 - <<'PY'
import csv
with open("experiments/datasets/enrichment/kev.csv", encoding="utf-8-sig", newline="") as handle:
    reader = csv.DictReader(handle)
    rows = [row for row in reader if row["dateAdded"] <= "2022-04-01"]
with open("experiments/datasets/enrichment/kev.previous.csv", "w", encoding="utf-8", newline="") as handle:
    writer = csv.DictWriter(handle, fieldnames=reader.fieldnames)
    writer.writeheader()
    writer.writerows(rows)
PY
```

Tables are rebuilt from the raw catalogues with the recorded command:

```bash
.venv/bin/python experiments/build_enrichment_tables.py \
  --cwe experiments/datasets/enrichment/raw/cwec_latest.xml.zip \
  --capec experiments/datasets/enrichment/raw/capec_latest.xml \
  --output-directory experiments/datasets/enrichment/tables \
  --manifest experiments/datasets/enrichment/manifest.json
```

The current CWE catalogue exposes no `Nature` on `Related_Attack_Pattern`; the
table records `unspecified` and the ablation reports that count. Record
`git rev-parse HEAD` with copied results.

Attribution and terms: KEV is published by CISA as a U.S. Government work;
ATT&CK is Apache-2.0; CWE and CAPEC use MITRE's terms; EPSS terms are in the
source archive. NVD notice: this product uses data from the NVD API but is not
endorsed or certified by the NVD.

### Ablation

```bash
.venv/bin/python experiments/enrichment_ablation.py \
  --config config/maintenance.example.json \
  --output output/enrichment-ablation.json
```

The report compares A (baseline), B (KEV/EPSS annotations without the KEV
trigger), B+ (with the trigger), and C (with relationship context), and records a
shadow counterfactual. `coverage.relationship_paths` is `0` for A, B, and B+ and
`24` for C, which proves the ablation actually isolates relationship context. On
the eight reference records no decision changes; the shadow would have produced
two reviews for version-excluded CVEs, which is why relationship context is not
treated as a decision signal.
