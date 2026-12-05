# Verification

Contributors: Zhuoyu, Yixiang

## Scope

This subproject checks TARA content for defects:

- Rule-based TARA verification.
- LLM-based TARA verification.
- Defect injection.
- Evaluation of the verification methods.

## Current status

Milestone 1 of the defect injector is implemented. It covers system `bbw`,
scenario `TS-BRK-01`, operators `C1a`, `C1b`, `C3` and `C4`, and the `local`
policy only.

The rule-based reviewer is implemented. It finds every defect in the current
dev split and gives no false positives there. The LLM-based reviewer and the
project evaluation are not started.

The injector and the rule-based reviewer call no model. The same input gives
byte-identical output.

## Implementation

Pipeline (`src/tara_verification/injection/`):

| Step | Module | Task |
|---|---|---|
| 1 | `load.py` | Read the inputs from a git revision, verify SHA-256, write canonical JSON |
| 2 | `index.py` | Build ID indexes by kind |
| 3 | `sites.py` | Enumerate injectable sites |
| 4 | `operators/` | Make one edit per site and the label, with hand-written expected violations |
| 5 | `validate.py` | Recompute independently and accept only the expected new violations |
| 6 | `write.py` | Write cases, labels, `rejected.jsonl` and `manifest.json` |

- `known_issues.py` lists the known baseline issues (B1–B9).
- The label and finding contract is in `src/tara_verification/contract/`.
  See [ADR 0001](docs/decisions/0001-label-and-finding-contract.md).
- The expected new violations of each operator are listed in
  [ADR 0001](docs/decisions/0001-label-and-finding-contract.md).
- The rule-based reviewer is in `src/tara_verification/review/rules/`. It
  imports nothing from `injection/` and never reads labels. It checks:
  - References: undefined or malformed IDs, IDs of the wrong kind,
    references into another scenario, interfaces that do not belong to the
    target component, and damage scenarios or parent components that do not
    match the asset.
  - Scores and risk: factor scores, totals, bands, OR aggregation, the
    copies in `risk_determination`, the risk matrix, the risk level, the
    overall impact, and the impacts expected by the item definition.
  - Summary table: one row per scenario, values that repeat the detailed
    section, and a critical attack path that follows the lowest score.
  - Rationale: a justification for every rated impact, a `scoring_basis`
    for every scored attack step, and no residual risk or feasibility before
    a measure is verified.
- `src/tara_verification/selfcheck.py` scores findings against the labels of
  one split, with the matching rules of ADR 0001. It is a self-check for
  reviewer development, not the project evaluation. It is outside `review/`
  because it reads labels.

## Setup

Python 3.10 or later. The runtime uses only the standard library.

```bash
cd verification
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

## Generate a defect dataset

Run from the repository root:

```bash
python -m tara_verification.injection \
  --repo . --system bbw --scenarios TS-BRK-01 \
  --operators C1a,C1b,C3,C4 --seed 295 --out verification/datasets/v0
```

- `--rev` selects the git revision of the inputs. The default is the
  development baseline `5ed3ae1`, with its recorded input hashes.
  `--rev worktree` reads the working tree.
- `--expect-sha256 ROLE=HASH` (`ROLE` is `tara`, `item` or `spec`) sets the
  expected input hashes for other revisions.
- `--overwrite` replaces an existing dataset directory. The tool deletes a
  directory only if it contains a `manifest.json`.

The tool writes this tree:

```text
datasets/v0/
  manifest.json             code commit, input hashes, seed, counts, skipped sites, duplicates
  rejected.jsonl            candidates that failed validation, with reasons
  labels/<case_id>.json     ground truth; never give it to a reviewer
  dev/context/              item definition and functional specification
  dev/cases/<case_id>/tara.json
```

Give only `dev/` to a reviewer.

## Run the rule-based reviewer

Before you run the reviewer:

1. Complete the [setup](#setup).
1. Generate a dataset as described in
   [Generate a defect dataset](#generate-a-defect-dataset).

Run from the repository root:

```bash
python -m tara_verification.review.rules \
  --split verification/datasets/v0/dev --out verification/findings/rules/v0-dev
```

The reviewer writes one `<case_id>.jsonl` per case, with one finding per line.
A case without findings gives an empty file. The format is the finding format
of [ADR 0001](docs/decisions/0001-label-and-finding-contract.md).

- The reviewer merges findings with the same category, `scenario_id` and
  `object_id`, because evaluation cannot tell them apart. For example, a wrong
  asset ID breaks both the reference and the summary row of its scenario, and
  gives one finding. The merged finding keeps every claim and every evidence
  entry. Merging does not change recall or false positives; it only removes
  repeated symptoms from the finding count.
- Each evidence entry quotes a value that occurs in the cited field. A finding
  cites the stated value and the values its claim rests on, such as the
  methodology table entry for a band or a risk value.

If the output directory is not empty, the reviewer stops. Pass `--overwrite`
to replace the `.jsonl` files. The reviewer does not delete a directory that
holds other files.

Do not write findings inside the dataset directory. The injector's
`--overwrite` deletes that whole directory.

To review one TARA, pass the TARA and its item definition. The findings go to
standard output:

```bash
python -m tara_verification.review.rules \
  --tara shared/reference-tara/bbw/reference-tara.json \
  --item shared/architecture/bbw/item-definition.json
```

On the development baseline `5ed3ae1`, BBW gives one finding, the known
baseline issue B1, and OTA-ADAS gives none. The evidence is shortened here:

```text
{"category": "contradiction", "location": {"scenario_id": "TS-BRK-02", "object_id": "AT-BRK-02-B2", "field": "target_interface"}, "claim": "target_interface must hold an interface ID, but CONN-BRK-01 is a connection.", "evidence": [...]}
```

## Score the findings on a split

Run from the repository root:

```bash
python -m tara_verification.selfcheck --dataset verification/datasets/v0 \
  --split dev --findings verification/findings/rules/v0-dev
```

The command prints recall and false positives per operator:

```text
operator  cases  detected  recall  false positives
C1a       9      9         100%    0
C1b       4      4         100%    0
C3        6      6         100%    0
C4        4      4         100%    0
```

- A finding detects a defect when its category, `scenario_id` and `object_id`
  match the label location or one of its accepted locations.
- A finding that matches no defect is a false positive. A finding on a known
  baseline violation, listed in `manifest.json`, is not.
- The command stops with an error if a case of the split has no findings file.

## Tests

```bash
cd verification
.venv/bin/python -m pytest -q
```

The tests read the inputs with `git show 5ed3ae1:<path>`. A CI checkout must
therefore include the full history (`fetch-depth: 0`). The tests do not use the
network.

## Known limitations

- Only one scenario (`TS-BRK-01`) and the `local` policy. `TS-BRK-01` has one
  attack step, so aggregation errors are not injected.
- C1b applies only to component and interface fields, as in the malformed
  references of the old TARA. Asset, damage and connection fields are not
  C1b sites.
- C1 covers only fields that hold item-definition IDs. TARA-internal
  references, such as `critical_attack_path`, come later with C2 and C5.
- IDs inside free text are not edited or checked.
- Validation checks M-tier rules only. It cannot detect a case that also
  contains an unintended L-tier defect.
- The rule-based reviewer treats a null value as "not assessed" and never
  reports it. It checks only OR gates, because the methodology describes the
  AND rule only in words.
- The rule-based reviewer checks attack steps against the architecture only:
  an interface must belong to the target component. Checks against attacker
  capabilities need judgement and belong to the LLM-based reviewer.
- One defect can break several values on different objects, for example a
  leaf total and the aggregate of its root. These stay separate findings, and
  only the label's accepted locations keep them from counting as false
  positives.
- The inputs are still read at `BASELINE_REV` (`5ed3ae1`), which has issue B1
  on `AT-BRK-02-B2`. The fix in `shared/` does not reach the injector until
  `BASELINE_REV` moves past it. Until then, do not inject defects into
  `TS-BRK-02`: matching ignores the field, so the B1 finding would count as
  detecting any `contradiction` defect on that node.
