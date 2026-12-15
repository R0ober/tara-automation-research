# 0003: L-tier labels and their cross-check

Status: Accepted

## The problem

The validator checks M-tier rules only. An L-tier defect breaks no
structural rule: an example is an attack step that the item definition
rules out. So no program can confirm that its label is right. The project
has one author, who is not a TARA expert. No external expert can annotate
the cases, because companies in the field keep their TARAs confidential.
The dataset still needs L-tier labels that can be trusted, and a record of
how far they can be.

## Options considered

- Leave L-tier defects out of v1.
- Let the author check every L-tier label alone.
- Ask an external expert to annotate the cases.
- **Make L-tier defects by code where a fixed rule can, and by written
  templates and patches otherwise. Two annotator models of different
  families label those cases blind, and the author decides every case that
  is not `agree`.**

## Rationale

Without L-tier defects the dataset tests only what the rule-based reviewer
already finds. The author alone has no second opinion, and no expert is
available. Two annotator models from different families give an
independent signal on every case. They do not replace an expert. The author
still decides, and each decision rests on text from the documents, not on
what a model said.

## Decisions

### How L-tier defects are made

- `C7` is made by code (`operators/c7.py`). A factor label changes with
  every value computed from it, and the `scoring_basis` keeps the old
  estimate in words. Its sites and wording come from fixed tables
  (`stated.py`) that only the author checked. It is not cross-checked.
- `I2` and `I3` are entries of `injection/templates.py`, one per scenario
  and operator, written for the development baseline. `I2` adds a step that
  uses a path the item definition excludes. `I3` adds a step that an
  enabled protection stops.
- `C8`, `U2` to `U5` and `I4` are hand-written patches in
  `verification/patches/`. Claude Sonnet drafted them, Claude Opus reviewed
  them, and the author checked them against the quoted evidence. Each has a
  `_why` comment that states the defect and its proof.
- A new attack step is the last child of the OR root, so it adds a path and
  changes no aggregate. In a tree with scores, the step scores above the
  tree minimum. In a tree without scores, the step has no score. The case
  adds no M violation and changes no band.
- A sentence anywhere in the TARA may state the opposite of the injected
  step or claim, for example "The item establishes no raw chassis-bus
  access through workshop diagnostics." The case deletes or rewrites it;
  otherwise the case would also be a contradiction. If the sentence is in
  another scenario, a patch edit names that scenario with `scenario_id`,
  and a template rewrite names its scenario ID. Those fields are never a
  label location.
- A label location is never a field whose name starts with `unscored_`.
  The annotator prompt tells reviewers to skip those fields, so no reviewer
  could match it. `patches.py` rejects such a location, also for templates.

### What each category needs

- `infeasible`: the item definition or the functional specification says
  that the step cannot happen. A stated requirement counts ("Root login
  requires a workshop SSH key"), as do an "only" rule and a switch set to
  `false`. The weakest accepted case infers the rule-out from an acceptance
  rule.
- `unsupported`: the documents neither confirm nor rule out the claim.
- A claim that only public CVE data rules out is `unsupported`, because the
  documents do not state that data. The patch format still accepts `I5`
  (a CVE that does not apply), but no v1 patch uses it.

### The cross-check

- Scope: cases with an L-tier defect except `C7` (no S-tier operator
  exists), and benign cases made from a hand-written patch. v1 has no such
  benign case, because the sample took no benign patch.
- Annotators: Qwen 2.5 14B Instruct and Mistral Small 3.2 24B Instruct,
  both Q4_K_M, on Minerva. Neither is a reviewer under evaluation.
- Input: a blind bundle with the TARA, the item definition and the
  functional specification of each case, and one fixed prompt. The output
  is findings in the format of ADR 0001.
- Both runs use the same sampling settings. `crosscheck compare` refuses
  runs that differ.
- A case agrees when both annotators give a valid result that matches the
  label by the evaluation's rules. For a benign case, a match means no
  finding on an edited object. A result is invalid when the run status is
  not `ok`, a finding was dropped, or truncation is suspected.
- Every status other than `agree` needs the author's decision: keep, change
  or drop, with a reason. Keeping a label that both valid annotators missed
  (`both_disagree`) needs evidence from the documents. Drop is only for a
  label that is wrong and cannot be fixed.
- Claude Sonnet drafts the decisions, Claude Opus reviews them
  independently, and the author makes them.
- A defect or benign case ID hashes the TARA only. A change to a case's
  TARA gives a new ID, and the author runs a new round on the new build. A
  change to the label alone keeps the ID and is not cross-checked again.
- The dataset configuration names the summary of the last round. Generation
  stops if the summary has pending decisions, or if its cases differ from
  the build's patch and template cases. The manifest records the summary
  with its SHA-256.
- ADR 0002 places the cross-check before the freeze.

## Consequences

- v1 needed two rounds. Round 1 kept 16 labels and changed 5:
  - two `I5` patches became `U5`;
  - two cases lost a sentence that denied the injected step;
  - one claim moved out of an `unscored_` field.

  All 5 changes touched the TARA. A search of every `I` and `U` patch case
  then removed more such sentences in 4 further cases. Together, 9 case IDs
  changed. Round 2 kept all 21 labels.
- No case had both annotators agree with the label in either round. Most
  misses had no finding at the defect's location. The most common wrong
  category called an infeasible step unsupported. Agreement between the
  annotators was low: in round 2, Cohen's kappa was 0.11 and Gwet's AC1
  0.23. The L-tier labels therefore rest on the author's decisions and
  their evidence, not on model agreement.
- Some matches have the right category and place but a wrong reason, so
  the agreement figures are optimistic.
- The annotators run at temperature 0 with a fixed seed. Still, 5 of 24
  outputs on the unchanged cases differed between the rounds, and 3 of them
  changed whether the result was valid or matched. Agreement therefore
  varies by a few cases from run to run.
- The baseline TARAs already name other CVEs. A finding on those does not
  match an injected CVE claim.
- A model drafted the patch text, so a model reviewer may find these
  defects more easily than defects written by a person. Reports give patch
  and template cases apart from generated ones.
- Reports state that there is one human annotator. They call the
  statistics agreement between two annotator models, not inter-annotator
  agreement.
- The templates and the `C7` tables exist only for the development
  baseline. A new baseline needs them rewritten and a new cross-check.

## Validation

- `tests/test_patches.py` and `tests/test_templates.py` check the patch
  format, edits in other scenarios, and the rejected locations.
- `tests/test_crosscheck.py` checks the bundle, the statuses, the decision
  rules, the refusal of runs with different settings, and the refusal of a
  summary that does not cover the build.
- `verification/experiments/minerva/crosscheck-v1/` holds the decisions and
  summaries of both rounds.
