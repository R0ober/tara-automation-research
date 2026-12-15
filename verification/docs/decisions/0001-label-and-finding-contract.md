# 0001: Label and finding contract

Status: Accepted

## The problem

The injector writes ground-truth labels. Each reviewer (rule-based and
LLM-based) writes findings. Evaluation must match findings to labels. All
three parts need one stable format for locations, evidence and edits. The
reference TARA has no IDs for some objects, for example summary rows.

## Options considered

- **Typed contract in `src/tara_verification/contract/` with JSON Schemas.
  Locations use IDs and field paths, never list indices.**
- Locations as JSON pointers with list indices.
- Free-form locations and fuzzy matching in evaluation.

## Rationale

IDs are stable when lists are reordered or when the injector inserts a node.
A reviewer cannot know the internal list indices, so a pointer location would
measure formatting skill, not review skill. A typed contract lets tests check
every label before it is written.

## Decisions

- `location` is `{scenario_id, object_id, field}`.
  - `object_id` is the ID of the nearest object that has its own ID: an
    attack-tree node, a requirement, a goal.
  - Scenario-level fields and summary-table rows have no own ID. For them
    `object_id` is the scenario ID and `field` is the full path from the
    scenario object, for example `risk_determination.inherent_risk_value`.
    Summary fields use the prefix `traceability_and_risk_summary.`, for
    example `traceability_and_risk_summary.inherent_risk`.
  - `field` is a dotted path without list indices.
  - Fields of `tara_metadata` have no scenario and no own ID. For them
    `object_id` is `tara_metadata` and `field` is the path inside it, for
    example `methodology.risk_matrix.Severe.Low` or `version`. A finding
    location in `tara_metadata` also uses `tara_metadata` as `scenario_id`.
    Labels already use this form for methodology evidence.
- `edits[].path` is an RFC 6901 JSON pointer into the TARA. It may contain
  list indices. It exists only in labels, which reviewers never see.
- `evidence[]` is `{document, object_id, field, quote, relation}`.
  - `document` is `tara`, `item_definition` or `functional_specification`.
  - `relation: "quote"` means that `quote` occurs in the resolved field.
  - `relation: "absent"` means that `quote` is an ID that the document does
    not define. Operator C1a uses this, because its evidence is the absence of
    an ID. `object_id` and `field` can be null for this relation.
  - Evidence lookup (`review/evidence.py`): in the TARA and the item
    definition, `object_id` is a top-level key (`tara_metadata`,
    `item_definition`) or the own ID of an object, that is the value of its
    first key ending in `_id` (for example `node_id`, `requirement_id`,
    `component_id`, `interface_id`). The functional specification has no
    structure; `object_id` and `field` are null and the quote is searched in
    the full text. A quote of a number or boolean is its JSON text, for
    example `"15"`. A list on the field path is searched element by element.
  - A number, a boolean, or a string value of fewer than four words must be
    quoted whole: `"1"` does not quote `15`, and `"Low"` does not quote
    `"Very Low"`. A part of a longer string, or of the functional
    specification, must start and end on token boundaries, so `"AT-1"` does
    not quote `"AT-1-B1"`. Otherwise a quote would "resolve" against a value
    that says something else.
- `base` records `system`, `tag`, `tara_sha256` and `item_sha256`. During
  development `tag` can be a commit. Dataset v1 must use a tag.
- `effect` records `band_changed` and `risk_changed`. The injector computes
  them from the methodology tables. It does not use the validator.
  - `band_changed` is true if the edit changes a feasibility band at the
    edited node. The band can be stated (a C4 band edit) or implied by the
    edited numbers (a C3 factor edit that moves the total into another band).
  - `risk_changed` is true if a correct propagation of the edit would change
    the inherent risk value. A null risk value never changes.
  - Values per operator:

    | Operator and site | `band_changed` | `risk_changed` |
    |---|---|---|
    | C1a, C1b | false | false |
    | C3 factor score | band of the new total differs from the stated band | matrix value for the implied root band differs from the stated risk |
    | C3 total score | false (the offset keeps the band) | false |
    | C4 leaf band | true | false (a leaf band is not an input of the risk lookup) |
    | C4 inner-node band (`aggregated_attack_feasibility` below the root) | true | false |
    | C4 root band, `risk_determination` band | true | matrix value for the new band differs from the stated risk |
    | C4 risk value and level | false | true |
    | C2, C5 summary impact or risk, C5 critical path, C6, U1, U6, I1 | false | false |
    | C5 summary feasibility | true | false (the summary is not an input of the risk lookup) |
    | C7 factor label (propagated) | the step's propagated band differs from its old band | the propagated risk value differs from the old one |
    | I2, I3 inserted attack step (L tier, local) | false (a scored step above the tree minimum, or an unscored step in a tree without scores, changes no band) | false |
- Each operator writes its expected new violations by hand, per site. It
  never calls `validate.violations()`, because the validator would then check
  itself. The validator accepts a case only if
  `violations(case) - violations(base)` equals this set. Each violation is
  `(rule, object_id, field)`. In the table, `TS` is the scenario ID, `leaf` is
  the edited attack-tree node, `ROOT` is the root node of the attack tree,
  and `summary.` stands for `traceability_and_risk_summary.`.

    | Operator and site | Expected new violations |
    |---|---|
    | C1a on `targeted_asset.asset_id` | `R-REF (TS, targeted_asset.asset_id)`, `R-SUMMARY (TS, summary.asset_id)` |
    | C1a on `associated_damage_scenario.damage_id` | `R-REF (TS, associated_damage_scenario.damage_id)`, `R-SUMMARY (TS, summary.damage_id)` |
    | C1a on `summary.asset_id` or `summary.damage_id` | `R-REF` and `R-SUMMARY`, both on the edited summary field |
    | C1a, C1b on any other reference field | `R-REF` on the edited field |
    | C3 factor score | `R-SCORE (node, attack_potential.<factor>.score)`, `R-SUM (node, attack_potential.total_score)` |
    | C3 total score (the band stays the same), on any node with `attack_potential` | `R-SUM (node, attack_potential.total_score)`. Add `R-AGG (parent, aggregated_attack_potential_score)` if the parent is an OR node whose aggregate followed the rule before the edit and does not after it. An AND parent never breaks. Add `R-AGG (node, aggregated_attack_potential_score)` if the node is an AND node with children whose aggregate equals its own total. Add `R-PATH (ROOT, critical_attack_path)` if the critical path took a lowest-scored child at every OR node before the edit and does not after it. A new value that would repair a baseline violation is never chosen |
    | C4 node band (`attack_potential.feasibility_rating`) | `R-BAND (node, attack_potential.feasibility_rating)` |
    | C4 inner-node band (`aggregated_attack_feasibility` below the root) | `R-BAND (node, aggregated_attack_feasibility)` |
    | C4 root band (`aggregated_attack_feasibility`, root only) | `R-BAND (ROOT, aggregated_attack_feasibility)`, `R-AGG (TS, risk_determination.aggregated_attack_feasibility)` |
    | C4 `risk_determination.aggregated_attack_feasibility` | `R-AGG (TS, risk_determination.aggregated_attack_feasibility)`, `R-SUMMARY (TS, summary.inherent_feasibility)`. Add `R-RISK (TS, risk_determination.inherent_risk_value)` if the matrix value for the new band differs from the stated risk |
    | C4 risk value and level, edited together | `R-RISK (TS, risk_determination.inherent_risk_value)`, `R-SUMMARY (TS, summary.inherent_risk)` |
    | C2 on a `critical_attack_path` entry below the root (a node of another attack tree) | `R-SCOPE (ROOT, critical_attack_path)` |
    | C2 on `summary.treatment_decision` (a goal or requirement of another scenario) | `R-SCOPE (TS, summary.treatment_decision)` |
    | C5 on `summary.inherent_impact`, `summary.inherent_feasibility` (the band) or `summary.inherent_risk` | `R-SUMMARY` on the edited summary field |
    | C5 on `critical_attack_path` (another root-to-leaf path that does not take a lowest-scored child at every OR node, or any path of a tree with no scored step) | `R-PATH (ROOT, critical_attack_path)` |
    | C6 on `associated_damage_scenario.impact_ratings.<dimension>.rating` (the highest of the four stays the same) | `R-SFOP (TS, associated_damage_scenario.impact_ratings.<dimension>.rating)` |
    | U1 on `associated_damage_scenario.impact_ratings.<dimension>.justification` (set to `""` or a placeholder) | `R-RATIONALE (TS, associated_damage_scenario.impact_ratings.<dimension>.justification)` |
    | U1 on `scoring_basis` of a scored attack step (set to `""` or a placeholder) | `R-RATIONALE (node, scoring_basis)` |
    | U6 residual feasibility: `proposed_risk_treatment.target_residual_feasibility` and `summary.residual_feasibility` set to the same band | `R-RESIDUAL` on both fields |
    | U6 residual risk: `target_residual_risk_value`, `target_residual_risk_level` and `summary.residual_risk` set together | `R-RESIDUAL` on all three fields |
    | I1 on `target_interface` (an interface whose endpoints do not include the step's `target_component`) | `R-ENDPOINT (node, target_interface)` |
    | C7 on `attack_potential.<factor>.label`, propagated (L tier) | none |
    | I2, I3: a new attack step, and the deletion or rewrite of sentences that state the excluded path or the protection (L tier) | none |

  A rationale (an impact `justification` or a `scoring_basis`) is missing
  when it is absent, not a string, or, trimmed and in lower case, one of
  `""`, `tbd`, `n/a`, `na`, `-`, `--`, `none` and `null`. U1 writes `""` or
  one of these words. Longer text, such as "To be determined later", counts
  as a rationale. The validator and the rule reviewer each implement this
  list.

  C1b does not apply to asset, damage or connection fields. Baseline
  violations, such as B1 at `5ed3ae1`, cancel out in the subtraction; v1 at
  `baseline-v1` has none. They
  are listed in `known_violations` in `manifest.json` (per system under
  `inputs.<system>` for a dataset configuration), so that evaluation does not
  count a finding on them as a false positive.
- A finding has `category`, `location`, `claim` and `evidence`. It uses the
  same location and evidence types as a label.
- Dataset layout (`review/layout.py`). A split directory holds
  `cases/<case_id>/tara.json` for every case. The item definition and the
  functional specification of a case are `cases/<case_id>/item-definition.json`
  and `cases/<case_id>/functional-specification.txt` if the case directory
  holds them, else `context/item-definition.json` and
  `context/functional-specification.txt` of the split. A case directory with
  only one of the two files is an error. With per-case context one split can
  mix systems; a split of one system can keep a single `context/`. The
  injector writes per-case context for every case of a dataset configuration
  (`--config`), and a single `context/` for one system and one split.
- A triple case (`case_type` `triple`) holds three defects of one system,
  `d1` to `d3`, each copied from an accepted single case of the same split.
  The three sit on different objects, share no edited path, location or
  expected violation, and pass validation together: the new violations are
  exactly the union of their expected sets. At most one of them per scenario
  is a score-chain defect (C3, C4, or a C5 critical path), so the `effect`
  and the expected violations of each, computed alone, also hold in the
  triple.
- Every split holds one clean case per system: the canonical baseline TARA,
  unchanged, with `case_type` `clean` and no defects. Evaluation counts its
  findings like those of any case, reports per clean case whether the
  reviewed TARA is the canonical baseline, and uses its findings as the
  baseline findings of the differential view for every case with the same
  `base.tara_sha256`. A separate clean-baseline run (`--tara-file`,
  `--clean-run`) is kept only for older datasets of one system without a
  clean case. Labels and `manifest.json` are outside the split directory. Both reviewers resolve the
  context with the same function.
- A benign case changes the baseline consistently and has `case_type`
  `benign` and no defects; every finding on it is a false positive. Its
  edits are not in the label, which has no place for them, but in
  `manifest.json` under `benign_cases`.
- Reviewer output is a run directory: `config.json` (with `reviewer`,
  `dataset`, `input_hashes` and `cases`), `summary.json`, and per case
  `cases/<case_id>/status.json`, `findings.json` and `evidence.json`. The LLM
  reviewer adds its prompt, requests and responses. Evaluation reads only this
  format.

## Consequences

- Evaluation matches on category plus `scenario_id` and `object_id`. `field`
  is reported but is not a match condition. Findings and defects of a case are
  paired one to one by a maximum matching. Defects are paired in label
  order, so the set of detected defects does not depend on the order of the
  findings; only which of several matching findings is the true positive
  does. This makes the scenario-ID
  convention for summary rows coarse: any finding on another scenario-level
  field of the same scenario matches. `accepted_locations` must list the
  other objects that also show the defect, for example the root node for a
  changed leaf total.
- A contract change requires an update of this ADR first.
- The JSON Schemas document the format for other tools. The runtime uses only
  the standard library, so it checks enumerated values with `check_label` and
  `check_finding`, not with a JSON Schema validator.

## Validation

`tests/test_contract.py` checks that the dataclass fields equal the schema
properties, that labels survive a round trip, and that `check_label` rejects
unknown values.
