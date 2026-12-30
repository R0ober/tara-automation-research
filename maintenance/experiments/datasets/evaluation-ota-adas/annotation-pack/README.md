# Annotation pack

You are acting as an automotive cybersecurity analyst. For each case, decide
whether the supplied TARA needs review because of the supplied change.

## Inputs

- `context/reference-tara.json` — the TARA under review.
- `context/item-definition.json` — the item definition, including component
  software identifiers and versions.
- `annotation-sheet.json` — one entry per case, with the change record and an
  empty `label` object.

## Decision values

- `review_required` — the change makes some part of the TARA outdated or
  unjustified: a threat scenario, an attack path assumption, a feasibility or
  risk rating, a treatment decision, or the coverage of an attack.
- `no_review` — the change does not require any TARA revision.
- `undecidable` — the supplied information is insufficient to decide; do not
  guess. Use this when applicability cannot be established from the artifacts.

## Fields to fill

- `decision` — one of the three values above.
- `affected_tara_elements` — for `review_required`, list the TARA element
  identifiers (threat scenario ids such as `TS-*` and attack-tree node ids
  such as `AT-*`) that would change. Use `[]` otherwise.
- `reason_class` — one of the closed set below.
- `confidence` — `high`, `medium` or `low`.
- `note` — one sentence explaining the decision.

## Closed reason classes

- `new_cve`
- `existing_reference`
- `version_excluded`
- `not_in_item`
- `unknown_applicability`
- `insufficient_information`
- `component_security_change`
- `component_version_change`
- `component_unchanged`
- `component_unknown`

## Rules

1. Judge only from the supplied artifacts. Do not consult the maintenance
   implementation, its tests, or any report it produced.
2. Do not infer a decision from the stratum or from case ordering; the pack
   exposes neither.
3. A version-range match is not exploit evidence. A CVE that applies to the
   installed version still needs a TARA element that the change would affect.
4. For component changes, decide from the change itself and the item definition.
5. Keep the case order and the existing keys; fill values in place.

Return the completed sheet as `../labels/annotation-sheet.labelled.json`.
Never store completed labels inside the blind pack. Before sealing, convert it
from the `maintenance/` directory:

```bash
.venv/bin/python experiments/evaluation/annotation_sheet.py convert \
  --sheet <dataset>/labels/annotation-sheet.labelled.json \
  --output <dataset>/labels/labels-model-new-a.json
```

The converter refuses to overwrite existing files. Use new filenames and seal
them explicitly; never overwrite tracked sealed labels. Repeat with a separate output name for the second independent annotation run.
