# Verification

Contributors: Zhuoyu, Yixiang

## Scope

This subproject checks TARA content for defects:

- Rule-based TARA verification.
- LLM-based TARA verification.
- Defect injection.
- Evaluation of the verification methods.

## Current status

The defect injector is implemented for systems `bbw` and `ota-adas` and
every scenario. Its M-tier operators, with the `local` policy, are `C1a`,
`C1b` (bad references), `C2` (a reference into another scenario), `C3`,
`C4` (scores, bands and risk), `C5` (summary row or critical path), `C6`
(impact versus `expected_sfop_impact`), `U1` (missing rationale), `U6`
(residual values without a verified measure) and `I1` (an interface of
another component). ADR 0001 lists the expected violations of each. `C7` is
an L-tier operator with the `propagated` policy: a factor label changes with
every value computed from it, but the `scoring_basis` still states the old
estimate in words. It breaks no M rule. `I2` and `I3` are L-tier entries
written per scenario (`templates.py`): a new attack step that uses a path the
item definition excludes (`I2`) or that an enabled protection stops (`I3`).
The injector also applies hand-written patches (`patches.py`) for the L-tier
operators that no program can make; the patches of v1 are in
`verification/patches/`.
[ADR 0003](docs/decisions/0003-l-tier-labels-and-cross-check.md) records how
L-tier labels are made and cross-checked.
The injector calls no model.
The same seed gives byte-identical output.

The rule-based reviewer is implemented. It finds every M-tier defect in the
current dev split and gives no false positives there. It finds none of the
L-tier `C7`, `I2` and `I3` defects, as expected: no structural rule can see
them. It calls no model, so the same
input gives byte-identical findings.

LLM reviewer A (one model request per case, no checklist, no few-shot
examples) and the evaluation are implemented. Reviewer A has run with
Gemma 3 27B on the older v0 dev split
([experiment record](docs/experiments/2026-12-06-gemma3-27b-v0.md)) and
twice on the v1 dev split, before v1 was frozen. It has not run on the v1
test split.

Reviewer B, which checks the findings of another reviewer, and the hybrid
reviewer H1 are implemented and tuned on dev.
[ADR 0004](docs/decisions/0004-reviewer-b-and-hybrid.md) records the design,
[the dev summary](docs/experiments/2026-12-26-dev-summary.md) compares all
configurations, and
[the test configurations](docs/experiments/test-configs.md) are frozen.

Reviewer D splits the review into four checkers that each ask one question
about one object, and a second model checks their findings.
[ADR 0005](docs/decisions/0005-decomposed-reviewer.md) records the design and the
results on dev and on a held-out extension of dev. The
[results on the test split](docs/experiments/2026-12-29-step11-results.md) are final;
the [blind reading](docs/experiments/2026-12-29-step11-blind-reading.md) gives them by
reason.

The cross-check tool (`crosscheck/`) is implemented: two annotator models
label the S- and L-tier cases blind, and the tool compares them with the
labels. Both annotators ran on Minerva in two rounds on v1
(`experiments/minerva/annotate/`). The author's decisions and the summaries
are in `experiments/minerva/crosscheck-v1/`.

## Implementation

Pipeline (`src/tara_verification/injection/`):

| Step | Module | Task |
|---|---|---|
| 1 | `load.py` | Read the inputs from a git revision, verify SHA-256, write canonical JSON |
| 2 | `index.py` | Build ID indexes by kind |
| 3 | `sites.py` | Enumerate injectable sites |
| 4 | `operators/` | Make one edit per site and the label, with hand-written expected violations |
| 5 | `validate.py` | Recompute independently. An M case must add exactly the expected new violations, an S or L case none. Evidence must match by the ADR 0001 rules |
| 6 | `write.py` | Write cases, labels, `rejected.jsonl` and `manifest.json` |

- `known_issues.py` lists the known issues (B1–B9) of each pinned baseline.
- `propagate.py` recomputes the structured values that follow from an edit
  of a factor label or impact rating (scores, aggregates, critical path,
  risk, summary row), for the `propagated` policy. It leaves prose as it is,
  and refuses a baseline that is not already consistent.
- `patches.py` reads hand-written patches, applies them to the baseline and
  validates the cases like generated ones.

Reviewer A (`src/tara_verification/review/`) and evaluation
(`src/tara_verification/evaluation/`):

| Module | Task |
|---|---|
| `review/llm/client.py` | Model config; OpenAI-compatible client (`urllib.request`) and `fake` backend |
| `review/llm/prompts/reviewer_a.system.txt`, `reviewer_a.v2.system.txt` | System prompts v1 and v2 (`--prompt-version`) |
| `review/llm/reviewer_a.py` | Build the request, check the context size, call, parse, retry once, write the run record |
| `review/llm/postfilter.py` | Model-free post-filter of a reviewer run (F1 null, F2 mechanical field, F3a factor table) |
| `review/llm/reviewer_b.py`, `review/llm/verify.py`, `prompts/reviewer_b.system.txt`, `reviewer_b.v2.system.txt` | Reviewer B: check each finding of a reviewer run (keep, drop, recategorize); prompts v1 and v2 (`--prompt-version`) |
| `review/hybrid.py` | Hybrid reviewer H1: rule findings plus an LLM run after F2, without duplicates |
| `review/evidence.py` | Check that each evidence quote occurs in the cited field (or that an `absent` ID does not occur) |
| `evaluation/match.py` | Match findings to label defects, duplicates, known issues, location-only matching |
| `crosscheck/targets.py` | Select the cases to cross-check |
| `crosscheck/bundle.py` | Write and check the blind bundle |
| `crosscheck/compare.py` | Compare annotator runs with the labels, check the author's decisions, summarize |
| `crosscheck/stats.py` | Raw agreement, Cohen's kappa and Gwet's AC1 |
| `evaluation/metrics.py` | Precision, recall, F1 with Wilson 95% intervals, groups, evidence, tokens, latency |
| `evaluation/report.py` | `report.md` |
| `evaluation/issues.py`, `baseline_issues.json` | Known baseline issues per baseline TARA SHA-256 |
| `evaluation/baseline.py` | Export the canonical baseline TARA; regenerate `baseline_issues.json` |

The reviewer reads only the split directory. It refuses a path with a
`labels` component and a directory that contains `manifest.json`. It does not
import `evaluation/` or `injection/`.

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
    a measure is verified. An empty text or a placeholder such as `TBD`
    counts as missing (the word list of ADR 0001).
- `src/tara_verification/review/layout.py` says where a reviewer finds the
  context of a case. Both reviewers use it, so they always read the same
  files.

## Setup

Python 3.10 or later. The runtime uses only the standard library.

```bash
cd verification
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

## Generate a defect dataset

To generate every split of several systems at once, pass a dataset
configuration. `configs/dataset-v1.json` holds the dev/test split of ADR 0002
on the development baseline. Run from the repository root (or pass
`--repo`):

```bash
python -m tara_verification.injection \
  --config verification/configs/dataset-v1.json --out verification/datasets/v1
```

- The configuration names each system's input revision as a full commit ID,
  the scenarios of each split, the operators and the seed. A system may also
  name a `tag`. Generation then stops unless the tag points at that commit,
  and the labels' `base.tag` is the tag (ADR 0001). v1 uses `baseline-v1`;
  run `git fetch --tags` if your clone does not have it. A split may
  override the operators and the seed. A scenario may be in one split only.
- A split may ask for triple cases per system (`"triples": {"bbw": 2}`). A
  triple applies the edits of three accepted single cases of that system to
  one TARA, on three different objects and over as many scenarios as the
  split has (at most three). The three share no edited path, location or
  expected violation, and at most one per scenario is a C3, C4 or C5
  critical-path defect, so each defect's `effect` and expected violations
  still hold. It is validated like any case: the new
  violations must be the union of the three expected sets. Its label has
  `case_type` `triple` and defects `d1` to `d3`. Each single case is used in
  at most one triple. Without a quota it stays in the dataset as well; with
  one, triples use only the single cases the sample left out. The tool warns
  when it builds fewer triples than asked for. Evaluation groups recall by
  `case_type` as well.
- A split may set a quota of single cases per defect category over all its
  systems (`"quota": {"C": 16, "U": 12, "I": 12, "clean_or_benign": 8}`,
  ADR 0002). The sample takes the operators of a category in turn, then the
  scenarios. It keeps one case per operator, scenario and field, so
  near-duplicates never fill the quota. With too few cases a category gets
  less, and the tool warns. The clean-or-benign quota counts the clean case
  of each system; benign cases fill the rest, one per scenario.
- Every case holds its own `item-definition.json` and
  `functional-specification.txt`, so one split can mix systems. Labels of all
  splits go to `labels/`. `rejected.jsonl` rows also name the split and the
  system.
- The manifest records the configuration and its SHA-256, the inputs and
  known issues of each system, the counts of each split and system, and
  under `samples` the quota, available and selected counts of each split.
  Under `files` it records the SHA-256 of every other file of the dataset,
  every case and label included (ADR 0002).
- Dataset v1 is frozen and committed in `verification/datasets/v1`. Regenerate
  it only before the first reviewer run on test, from committed code. After
  that run the test split never changes (ADR 0002).
  `test_the_v1_test_split_is_pinned` pins a digest of the test cases, their
  labels and their manifest entries, so a regeneration that changes test
  fails until the digest is updated.
- The same configuration gives byte-identical output, apart from `code` in
  the manifest. The dataset is written to a new directory beside `--out` and
  moved into place at the end, so a failed run leaves an old dataset as it
  was. `--config` cannot be combined with `--system`, `--scenarios`,
  `--operators`, `--seed`, `--rev`, `--split` or `--expect-sha256`.

To generate one split of one system, run from the repository root:

```bash
python -m tara_verification.injection \
  --repo . --system bbw --scenarios TS-BRK-01 \
  --operators C1a,C1b,C3,C4 --seed 295 --out verification/datasets/v0
```

- `--rev` selects the git revision of the inputs. The default is the
  development baseline `05c511e`. The older baseline `5ed3ae1` (with B1, B3
  and B9) is also pinned: either one checks its recorded input hashes, also
  when abbreviated. `--rev worktree` reads the working tree.
- The manifest records `baseline_rev`, the pinned baseline whose input files
  match, and its `known_issues` and `known_violations`. For inputs that match
  no pinned baseline, all three are `null`.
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

One of the cases is the clean case: the canonical baseline TARA, unchanged,
with a label of `case_type` `clean` and no defects. `manifest.json` lists it
under `clean_cases`. Its ID hashes the split as well as the content, so the
clean cases of dev and test never share an ID or a label file. Its findings
count in the metrics like any case: a finding on it is a false positive
unless it is a known baseline issue.
Evaluation also uses them as the baseline findings of the differential view.

A split with a quota may also hold benign cases (`benign.py`): a consistent
re-estimation of one attack step, with a label of `case_type` `benign` and
no defects. Factor labels change, and the words of `scoring_basis` that
state them change with them. Either two labels change so that their scores
cancel, or one label changes on a step that is not the lowest of its tree,
so the tree score, the risk and the rationales that state them still fit.
Any finding on a benign case is a false positive. `manifest.json` lists each
benign case with its edits under `benign_cases`.

### I2 and I3 entries

`I2` and `I3` add an attack step that the item definition rules out. They
are not generated from sites: `templates.py` holds one entry per scenario
and operator, written for the development baseline `05c511e`, in the patch
format below. A configuration that lists `I2` or `I3` gets the entries of
those operators; on other inputs the run stops.

- `I2` uses an excluded path, for example raw chassis frames through the
  OBD-II port while `raw_chassis_can_forwarding_enabled` is `false`. `I3`
  meets an enabled protection, for example an image signed with a key that
  is not a configured trusted signer.
- The step is the last child of the OR root. In a tree with a scored step,
  the step is scored from its factor labels and its total is above the
  tree's minimum, so no score, band, critical path or risk changes. In a
  tree without a scored step it has no score.
- Where the baseline states in prose that the path is excluded, that the
  protection exists, or that the case is unscored or unresolved, the entry
  deletes or rewrites that sentence in the same case. Otherwise the TARA
  would contradict itself, and the case would hold a contradiction, not
  only an infeasible step. A field whose name says `unscored_` keeps its
  name; its text then says that the attack tree scores the case.
- A step whose actor the baseline does not establish states it as an
  assumption, so the excluded path or the protection is the only reason the
  step fails.
- An end-to-end CRC, BLE pairing with the published passkey and the cabin
  Wi-Fi key are not used as `I3` protections: they do not stop a forged
  message.
- Each entry is applied and validated like a patch. `manifest.json` lists
  the entries under `templates`, with their split, case ID and whether the
  sample took them.

### Hand-written patches

A configuration may name a directory of hand-written patches with a
top-level `"patches"`, relative to the repository root. A patch is a JSON
file `<patch_id>.json` for one of the operators `C8`, `U2` to `U5`, `I4` and
`I5` (L tier), or a wording-only benign case (`"operator": "benign"`).
No patch of `verification/patches/` uses `I5`: the cross-check of dataset v1
found that ruling out a CVE needs public CVE data that the documents do not
state, so the two former `I5` patches are now `U5`.
The module docstring of `patches.py` gives the format; the files in
`tests/fixtures/patches/` are examples.

The patches in `verification/patches/` were drafted by Claude Sonnet,
reviewed by a second model (Claude Opus) and checked by the author against
the quoted evidence. The author is not a TARA expert. Each file has a
`_why` comment that states the defect and its proof in plain words. Because
a model wrote the defect text, a model reviewer may find these defects more
easily than defects written by a person; report patch cases apart from
generated ones. Each edit names an object of the
patch's scenario and a field, and either replaces the whole value (with the
baseline value as `before`), replaces or deletes sentences of a text, or
inserts an item into a list.

- The label `location` must be a field that an edit changes, in the
  patch's scenario. Accepted locations must exist in their scenario.
- A label location is never a field whose name starts with `unscored_`:
  the annotator prompt tells reviewers to skip those fields.
- An edit with its own `scenario_id` edits an object of another scenario.
  Other scenarios may state that the injected path does not exist ("The
  item establishes no raw chassis-bus access through workshop
  diagnostics."), which would make the case a contradiction, so the patch
  deletes or rewrites that sentence. The I2 and I3 entries of
  `templates.py` do the same. Such a field is never a location or an
  accepted location, and a benign patch has no such edit.
- The only field outside every scenario that a patch may edit is
  `tara_metadata.assessment_status`, and only when its baseline text names
  the patch's scenario. A `U2` patch that closes an open scenario uses it,
  so the status no longer calls the scenario open. It is never a location.
- A patch goes to the split that holds its scenario. In a split with a
  quota it takes its operator's turn after the configured operators; a
  benign patch competes for the benign places after the generated benign
  cases. Patches are shuffled apart from generated cases, so adding one
  changes a generated case only by taking its quota place. Without a quota
  every patch is kept. The tool warns about a patch in no split and a patch
  the sample did not take.
- Every patch is applied and validated, also one in no split. A patch that
  does not apply or fails validation stops the run, with every problem
  listed. Validation is the same as for a generated case: only the declared
  fields change, `before` matches the baseline, no M violation is added,
  and every evidence quote is found.
- `manifest.json` lists every patch file with its SHA-256, split, case ID
  and whether the sample took it, under `patches`. A configuration without
  `"patches"` writes no patch keys.

To check the patches of a directory while you write them, run from the
repository root:

```bash
python -m tara_verification.injection.patches --repo . --dir verification/patches
```

Without `--config` it checks against the development baseline (or
`--rev`). With `--config`, it uses the configuration's patch directory and
the revision of each system, as a dataset run does.

It writes nothing and prints one line per patch:

```text
ok U3-BRK-04-seed-retry.json -> c-6a1e9d
1 patches apply and validate
```

If a patch fails, it lists every problem and exits with 2.

A case directory may also hold its own `item-definition.json` and
`functional-specification.txt`. A reviewer then uses these files instead of
`dev/context/`, so one split can hold cases of several systems. A case with
only one of the two files is an error. See
[ADR 0001](docs/decisions/0001-label-and-finding-contract.md).

## Run the rule-based reviewer

Before you run the reviewer:

1. Complete the [setup](#setup).
1. Generate a dataset as described in
   [Generate a defect dataset](#generate-a-defect-dataset).

Run from the repository root:

```bash
python -m tara_verification.review.rules \
  --split verification/datasets/v0/dev --out verification/runs/rules-v0-dev
```

The reviewer writes a run directory in the format of an LLM reviewer run (see
[Run record](#run-record)), so [evaluation](#evaluation) reads both:

```text
runs/rules-v0-dev/
  config.json        reviewer "rules", split, input file hashes, code commit, times
  cases/<case_id>/
    findings.json    {"case_id", "findings": [...]}, in the format of ADR 0001
    evidence.json    per evidence item: resolved true/false and the reason
    status.json      always "ok", with zero model calls and tokens
  summary.json       cases and findings
```

There is no prompt, request or response, because the reviewer calls no
model. `findings.json`, `evidence.json` and `status.json` are byte-identical
for the same input; `config.json` records the time of the run.

- The reviewer merges findings with the same category, `scenario_id` and
  `object_id`, because evaluation cannot tell them apart. For example, a wrong
  asset ID breaks both the reference and the summary row of its scenario, and
  gives one finding. The merged finding keeps every claim and every evidence
  entry. Merging does not change recall or false positives; it only removes
  repeated symptoms from the finding count.
- Each evidence entry quotes a value that occurs in the cited field. A finding
  cites the stated value and the values its claim rests on, such as the
  methodology table entry for a band or a risk value.

If the run directory is not empty, the reviewer stops. Pass `--overwrite` to
replace it. The reviewer replaces only a rule-reviewer run that holds nothing
but its own files.

Do not write runs inside the dataset directory. The injector's `--overwrite`
deletes that whole directory.

A dataset of the injector already holds a clean case, so a separate clean
run is not needed. For an older dataset without one, export the canonical
baseline TARA as described in [Clean baseline](#clean-baseline) and pass it
with `--tara-file`:

```bash
python -m tara_verification.review.rules \
  --split verification/datasets/v0/dev \
  --tara-file verification/datasets/baseline/bbw-5ed3ae1.tara.json \
  --out verification/runs/rules-clean
```

To review one TARA, pass the TARA and its item definition. The findings go to
standard output:

```bash
python -m tara_verification.review.rules \
  --tara shared/reference-tara/bbw/reference-tara.json \
  --item shared/architecture/bbw/item-definition.json
```

On the development baseline `05c511e`, neither system gives a finding. On
the older baseline `5ed3ae1`, BBW gives one finding, the known baseline issue
B1. The evidence is shortened here:

```text
{"category": "contradiction", "location": {"scenario_id": "TS-BRK-02", "object_id": "AT-BRK-02-B2", "field": "target_interface"}, "claim": "target_interface must hold an interface ID, but CONN-BRK-01 is a connection.", "evidence": [...]}
```

## LLM reviewer A

### Model config

A model config is a JSON file in `configs/`. Never put a key in it;
`api_key_env` names the environment variable that holds the key.

| Field | Meaning |
|---|---|
| `backend` | `openai` (OpenAI-compatible `/v1/chat/completions`) or `fake` |
| `base_url` | Server URL, for example `http://127.0.0.1:8080/v1` (`openai` only) |
| `model` | Model ID sent in the request |
| `api_key_env` | Environment variable with the API key, or `null` |
| `temperature`, `top_p`, `seed`, `max_tokens` | Sent as given; `null` values are omitted |
| `context_tokens` | Context size of the server. Estimated input tokens plus `max_tokens` must fit |
| `timeout_s` | Request timeout |
| `response_format` | `json_schema` (sends the findings schema), `json_object` or `none`. If the server answers HTTP 400 and the error body names `response_format` or `json_schema`, the request is sent once more without it and the case records `response_format_fallback`; any other HTTP 400 makes the case an `error` |
| `max_retries`, `backoff_s` | Retries of network errors and HTTP 5xx, with exponential backoff. HTTP 4xx is not retried |
| `responses_file` | `fake` only: JSON file relative to the config |

The model, context size and sampling parameters are a group decision (D4).
`configs/example.json` is a template with placeholders.

The `fake` backend makes no network call. `responses_file` maps a case ID to
a response: a string (the raw model text), any other JSON value (sent as its
JSON text), or a list of those, returned one per call (the last one repeats).
A case without an entry gets `{"findings": []}`. `configs/fake.json` with
`configs/fake-responses.v0.json` exercises every evaluation outcome on
dataset v0; it is a pipeline demo, not model output.

### Run

From the repository root:

```bash
python -m tara_verification.review.llm \
  --split-dir verification/datasets/v0/dev \
  --config verification/configs/fake.json --run-id demo-fake
```

- `--run-id` defaults to `<UTC timestamp>-<config SHA-256[:6]>`. Runs are
  written to `verification/runs/<run_id>/` (git-ignored; `--runs-dir` changes
  the parent).
- `--cases c-xxxxxx,...` reviews only these cases.
- `--resume` continues a run: cases with status `ok` are kept, the others are
  run again. The model config, prompt and inputs must be unchanged.
- The exit code is 0 if no case has status `error`, 1 otherwise, 2 for a
  usage or input error.

Each case is one request: the system prompt, then one user message with the
item definition, the functional specification and the TARA, each under a
heading such as `=== ITEM DEFINITION (item_definition) ===`. If the output is
not usable (not JSON, not `{"findings": [...]}`, or no valid finding), the
reviewer sends the same conversation once more with the answer and a message
that names the error. If that also fails, the case is `invalid_output` with no
findings. Invalid findings next to valid ones are dropped and listed in
`findings.json`.

`--prompt-version` selects the system prompt: `v1` (`reviewer_a.system.txt`,
the default) or `v2` (`reviewer_a.v2.system.txt`). A prompt file is never
edited; a change is a new file and a new version. `config.json` records the
version, the file and its SHA-256 under `prompt`, and a run cannot be resumed
with another version. The changes from v1 to v2 are listed in
[the prompt record](docs/experiments/2026-12-17-reviewer-a-prompt-v2.md).

### Clean baseline

A dataset of the injector holds a clean case, which the normal run reviews;
evaluation refuses a separate clean run next to it. The steps below are for
an older dataset without a clean case, of one system only.

Export the baseline TARA the dataset was generated from, in the same
canonical layout as the cases, then review it with `--tara-file`. Pass that
baseline's `--rev` (the manifest's `inputs.rev`): the default is the current
development baseline, and older datasets such as v0 come from `5ed3ae1`. The
case ID is the content hash of the file (`c-717308` for the `bbw` baseline at
`5ed3ae1`).

```bash
python -m tara_verification.evaluation.baseline --rev 5ed3ae1 export \
  --system bbw --out verification/datasets/baseline/bbw-5ed3ae1.tara.json
python -m tara_verification.review.llm \
  --split-dir verification/datasets/v0/dev \
  --tara-file verification/datasets/baseline/bbw-5ed3ae1.tara.json \
  --config verification/configs/fake.json --run-id demo-fake-clean
```

### Run record

```text
runs/<run_id>/
  config.json        model config and its SHA-256, prompt SHA-256, split, input
                     file hashes, code commit, start, end and resume times
  prompt/            copy of the prompt used
  cases/<case_id>/
    request.json     messages and parameters of every request (including the retry)
    response.json    raw responses, usage, latency, attempts
    findings.json    valid findings, dropped findings with reasons, invalid_output reason
    evidence.json    per evidence item: resolved true/false and the reason
    status.json      ok | invalid_output | error, error text, retried, token usage, latency
  summary.json       counts by status, findings, dropped findings, retries, model calls
```

Evidence resolution never changes or drops a finding. It feeds the
"unresolved evidence" metric, which is unrelated to the category
`unsupported`. A quote of a number or of a short value must be the whole
value: `"1"` does not resolve against `15`, and `"Low"` does not resolve
against `"Very Low"`. A part of a value resolves only in prose of at least
four words, on token boundaries.

### Post-filter

`review/llm/postfilter.py` drops findings of a run by rules that need no model
and writes a new run directory in the same format. It reads only the run and
the split directory (the TARA of each case), never labels or the rule
reviewer's output, and refuses a split whose TARA files differ from the
source run's `input_hashes`.

| Filter | Drops a finding when |
|---|---|
| F1 | its location resolves in the TARA to values that are all `null` (any category) |
| F2 | it is a contradiction on a field the rule reviewer checks in full (scores, bands, aggregates, risk values, references, summary copies, residual values) and has no free-text evidence |
| F3a | it is a contradiction on a factor table entry or a factor label or score, has no free-text evidence, and every rated node it names uses a label of the table with the table's score |

The exact rules, the field list and the definition of free-text evidence are
in the module docstring. The stand-alone LLM configuration uses F1 and F3a;
F2 is used only in the hybrid reviewer.

```bash
python -m tara_verification.review.llm.postfilter \
  --run verification/runs/<run_id> --split-dir verification/datasets/v1/dev \
  --filters F1,F3a --run-id <run_id>-f13a --runs-dir verification/runs/postfilter
```

The new run copies `prompt/`, `status.json` (with `n_postfiltered`) and the
kept findings with their evidence resolution. `config.json` gets a
`postfilter` block (filters, filter version, source run ID, code commit), and
`postfilter.json` lists every dropped finding with the rules that matched and
why.

## LLM reviewer B

Reviewer B checks the findings of a reviewer A run (raw or post-filtered) or
of a rule reviewer run,
one model request per finding, and writes a new run in the A format. Each
request holds the three documents, as for A, then the finding and the result
of A's evidence check for each of its quotes. B sees no other finding of the
case. The design is in
[the design note](docs/experiments/2026-12-17-reviewer-b-design.md).

```bash
python -m tara_verification.review.llm.verify \
  --source-run verification/runs/<a_run_id> --split-dir verification/datasets/v1/dev \
  --config verification/configs/fake.json --run-id <b_run_id>
```

`--prompt-version` selects the system prompt, `v1` (default) or `v2`
([change record](docs/experiments/2026-12-26-reviewer-b-prompt-v2.md)). With
`v2`, B writes its analysis first and its decision last.

B answers `keep`, `drop` or `recategorize`, with evidence and a reason. The
effective decision per finding:

| Effective decision | When | Finding in the B run |
|---|---|---|
| `keep` | B keeps it and its evidence is verified | A's location and claim, B's evidence |
| `recategorize` | as `keep`, with another category whose evidence rules B's evidence meets | as `keep`, with B's category |
| `drop` | B drops it | removed |
| `drop_unverified` | B keeps or recategorizes it, but its evidence is not verified or does not meet the rules of the new category | removed |
| `b_invalid` | B's answer is invalid after one retry | A's finding unchanged |
| `b_error` | the request failed; the case status is `error` | A's finding unchanged |

Evidence is verified if at least one item resolves (`evidence.py`) and every
other item either resolves or is a quote that occurs in its document at
another path. The evidence rules per category: a contradiction quotes two
places, an infeasible step quotes the item definition or the specification,
and an unsupported finding first quotes the TARA.

`cases/<id>/verdicts.json` records, per finding of the source run, A's
finding and evidence check, B's parsed answer, the resolution of B's
evidence, the effective decision, tokens and latency. `config.json` names the
source run, its prompt and post-filter, and B's prompt version and SHA-256.
The run refuses a split whose TARA files differ from the source run's
`input_hashes`. With `--resume`, complete cases are kept.

## Hybrid reviewer H1

H1 = the rule reviewer + (A → F1 + F3a → B → F2), with prompt v1 of A and
prompt v2 of B ([ADR 0004](docs/decisions/0004-reviewer-b-and-hybrid.md)). The tool takes a rule
run and an LLM run that went through F1 + F3a (and B), applies F2 to the LLM
side, and adds the rule findings. It makes no model calls. An LLM finding
with the same `(scenario_id, object_id, category, field)` as a rule finding
of the case is dropped as a duplicate, and the rule finding stays. Fields
are compared without list indices; an empty field falls back to the first
three parts. The design is in
[the design note](docs/experiments/2026-12-17-hybrid-design.md).

```bash
python -m tara_verification.review.hybrid \
  --rules-run verification/runs/rules-v1-dev --llm-run verification/runs/<llm_run_id> \
  --split-dir verification/datasets/v1/dev --run-id <h1_run_id> \
  --runs-dir verification/runs/hybrid
```

The tool refuses an LLM run that already went through F2, runs with
different cases, and TARA hashes that differ between the split and the two
runs. `hybrid.json` names the source of every finding and lists the LLM
findings dropped by F2 or as duplicates. The case status takes the worse
status of the two sides, and the LLM side's tokens and latency.

## Evaluation

```bash
python -m tara_verification.evaluation \
  --labels verification/datasets/v0/labels \
  --run verification/runs/rules-v0-dev --out verification/runs/rules-v0-dev/eval
```

An LLM run is evaluated the same way. For an older dataset without a clean
case, add `--clean-run` with the run on the exported baseline.

It writes `metrics.json` and `report.md`: a summary table, tables by
`category`, `tier`, `origin`, `operator` and `scenario_id`, one row per
case, every false positive with its location, claim and evidence result,
and one row per clean case: its false positives and known issues, and
whether the reviewed TARA is the canonical baseline of its system.

Matching (ADR 0001), per case, findings in output order:

1. Same category and `(scenario_id, object_id)` equal to the defect location
   or an accepted location: the finding matches the defect. `field` is not a
   condition. Findings and defects are paired one to one by a maximum
   matching, so a finding that matches two defects does not take the only
   defect another finding matches. A paired finding is a TP; a matching
   finding that is not paired is a duplicate (not FP).
2. A remaining finding whose `object_id` belongs to a known baseline defect
   (B1 `AT-BRK-02-B2`, B2 `CSR-BRK-02.1` and `CSR-BRK-03.1`, B3
   `INT-ETH-TSN-BRAKE`, B9 `tara_metadata`) is a `known_issue` (not FP).
   `tara_metadata` holds unrelated fields, so its entries also compare the
   field: B9 matches only a field that starts with `version`.
   B3 is in the item-definition name of the interface; the TARA has no copy of
   the name, so the nodes that target the interface are not included.
3. Every other finding is an FP. An FP whose `(object_id, field)` is a known
   non-defect (a null risk field of the baseline, or a B8 numbering gap) is
   tagged with its code in the report. B7 (`AT-OTA-03-B1.target_interface`
   is null on purpose) is a non-defect of the `ota-adas` baseline.

Location-only matching drops the category condition and is reported
separately. The differential view takes the baseline findings of each case
from the clean case of the same baseline (`base.tara_sha256`), so one split
can hold several systems. A case without a clean case of its baseline gets a
warning and is left out of that view. The report also gives precision
without the clean cases, which compares with runs scored before clean cases
existed.

The known-issue table `evaluation/baseline_issues.json` is keyed by the
SHA-256 of the raw baseline TARA (the label field `base.tara_sha256`), so a
new baseline never uses an old table. Regenerate it after editing
`evaluation/issues.py` or the baseline:

```bash
python -m tara_verification.evaluation.baseline issues
```

## Cross-check the S and L labels

No program can confirm the label of an S- or L-tier case. Two annotator
models from different families, Qwen2.5-14B-Instruct and
Mistral-Small-3.2-24B-Instruct-2506, each label these cases blind. Neither
model is, or will be, a reviewer under evaluation. A case where any
annotator disagrees with the label, or gives no valid result, goes to the
author.

The cross-check covers:

- cases with an S- or L-tier defect, except `C7`: hand-written patches and
  the `I2` and `I3` entries;
- benign cases made from a hand-written patch.

It skips M-tier cases, whose labels the validator guarantees, and `C7` and
score-only benign cases, whose labels follow fixed phrase tables.

### Run the cross-check

All commands run from `verification/`. `DATASET` is a generated dataset
directory, for example `datasets/v1`.

1. Write the blind bundle:

   ```bash
   .venv/bin/python -m tara_verification.crosscheck export --dataset DATASET
   ```

   The bundle goes to `build/crosscheck-input/` (`--out` to change it). It
   holds only `cases/<case_id>/` with the TARA and the case's own context.
   No label, manifest, patch file or split name enters it; the tool checks
   this and removes the bundle if the check fails. An existing non-empty
   directory is refused.

2. Run each annotator on the bundle, next to a running model server:

   ```bash
   .venv/bin/python -m tara_verification.crosscheck annotate \
     --config configs/annotator-qwen2.5-14b.json --run-id qwen \
     --base-url URL --runtime-info RUNTIME
   ```

   ```bash
   .venv/bin/python -m tara_verification.crosscheck annotate \
     --config configs/annotator-mistral-small-3.2-24b.json --run-id mistral \
     --base-url URL --runtime-info RUNTIME
   ```

   `URL` is the server's OpenAI-compatible base URL. `RUNTIME` is the JSON
   file with the model file, revision and SHA-256, the llama.cpp image and
   the server arguments, as for reviewer A; compare refuses a real model run
   without it. This is the reviewer A runner with two differences: it uses
   the fixed annotator prompt (`crosscheck/prompts/annotator.system.txt`),
   and it does not ask again after an invalid answer, because temperature 0
   and a fixed seed give the same answer. A failed request is still retried,
   also by `--resume`; an invalid answer is kept. The run record has
   `"reviewer": "annotator"`, and evaluation refuses such a run.

   On Minerva, a job serves the model and runs this step; see
   [Cross-check annotators](experiments/minerva/README.md#cross-check-annotators).

3. Compare both runs with the labels:

   ```bash
   .venv/bin/python -m tara_verification.crosscheck compare --dataset DATASET \
     --run qwen=runs/qwen --run mistral=runs/mistral \
     --decisions DECISIONS --out OUT
   ```

   `DECISIONS` is the author's decisions file, optional until you have
   one. `OUT` is the directory for `crosscheck.jsonl` and `summary.json`.

The compare step needs exactly two runs. It refuses runs that are not
annotator runs, runs with another prompt than the annotator prompt, runs
whose input files differ from the dataset, two runs with the same model,
two runs with different settings (temperature, top_p, seed, max_tokens,
context_tokens, response_format),
and a `--decisions` path that does not exist. It prints one line:

```text
3 cases: agree 1, disagree 0, both_disagree 2, invalid 0; 2 of 2 decisions pending
```

### How a case is judged

- An annotator agrees with a defect label when at least one of its findings
  matches the defect by the evaluation rules (category, and location or an
  accepted location). Its other findings are only recorded.
- An annotator agrees with a benign label when it has no finding on an
  object that the benign edit touched.
- An annotator has no valid result when its output is invalid, when the
  parser dropped a malformed finding, or when the run saw signs of
  truncation. A valid empty list on a defect case is a miss.
- Case status: `agree` when every annotator agrees; `invalid` when any has
  no valid result; `both_disagree` when both are valid and neither agrees;
  `disagree` otherwise. Every status but `agree` needs a decision.

`crosscheck.jsonl` has one row per case: its source (patch ID, or operator
and location), the label, each annotator's rating and matching finding, the
status and the decision.

### Record the author's decisions

The decisions file maps case IDs to one of three decisions:

```json
{"decisions": {"c-6a1e9d": {
  "decision": "keep",
  "reason": "The item definition does not specify a retry limit.",
  "evidence": [{"document": "item_definition", "object_id": "COMP-EBCM",
                "field": "diagnostic_programming.security_access_retry_policy",
                "quote": "Not specified", "relation": "quote"}]}}}
```

- `keep` keeps the label, `change` means the author fixes the label (edit
  the patch and generate again), and `drop` removes the case.
- A reason is always required. The only allowed reason to drop is that the
  label is wrong and cannot be fixed.
- Evidence is optional, but each item given must resolve in the case's
  documents. Keeping a `both_disagree` label needs it.
- A decision for a case that needs none, or for an unknown case, is an
  error.

### Read the summary

`summary.json` records:

- each annotator's run ID, model, sampling parameters, config and prompt
  SHA-256, and serving environment (model file and image);
- per annotator: valid cases and agreement with the label, with a 95%
  Wilson interval;
- between the annotators, over the cases where both are valid: n, the
  number left out as invalid, raw agreement, Cohen's kappa and Gwet's AC1
  over `contradiction`, `unsupported`, `infeasible` and `none`, and the 2×2
  match table. Kappa is null when both always give the same single
  category. This is agreement between two models, not human
  inter-annotator agreement;
- the decisions: keep, change, drop and pending, also for `both_disagree`
  and for `invalid`, and for all cases by the number of annotators that
  agreed (0, 1 or 2), where `agreed` counts the cases that needed no
  decision.

A dataset configuration may name the summary with a top-level
`"crosscheck"`, relative to the repository root. The manifest then holds
it, with its SHA-256, under `crosscheck`. A summary with pending decisions
stops the run, and so does a summary whose cases differ from the build's
patch and template cases. The summary belongs to the build that was
cross-checked. A case ID hashes the case's TARA only: a change to
the TARA gives a new case ID in the next build, and a change to the label
alone (such as its category) keeps the ID.

## Tests

```bash
cd verification
.venv/bin/python -m pytest -q
```

The tests read the inputs with `git show <rev>:<path>` at both pinned
baselines. A CI checkout must therefore include the full history
(`fetch-depth: 0`). The tests do not use the network.

CI runs the tests on Python 3.10 and 3.12 when a pull request or a push to
`main` or `verification/injector` changes `verification/` or `shared/`. See
`.github/workflows/verification.yml`.

## Known limitations

Reviewer A and evaluation:

- Context size: the largest BBW case is about 77,000 characters (item
  definition 28k, specification 20k, TARA 29k), about 23,700 tokens with the
  prompt. The Minerva jobs serve a 32,768-token context and keep 4,096 for
  the output, so the margin is about 5,000 tokens. Documents are never
  truncated; a case that does not fit is refused.
- Minerva has no shared model server. The jobs in `experiments/minerva/`
  start `llama-server` inside the Slurm job and run the reviewer or the
  annotator in the same job.
- The token estimate (characters / 3.5) is rough. The `fake` backend reports
  estimated token counts and zero latency.
- Dataset v0 has only `contradiction` defects in one scenario, so recall for
  `infeasible`, `unsupported` and for other scenarios cannot be measured yet.
- Matching on `(scenario_id, object_id)` is coarse for scenario-level fields
  (ADR 0001).
- Known defects match on `object_id` only (plus a field prefix on
  `tara_metadata`), so any finding on `AT-BRK-02-B2`, `CSR-BRK-02.1` or
  `CSR-BRK-03.1` counts as a known issue, whatever its claim.

Injector:

- Only `C7` uses the `propagated` policy. `propagate.py` does not recompute
  residual values or the numbers in prose. `C7` sites, and the templates
  with which `C7` rewrites the numbers in a risk rationale, come from
  hand-made tables (`stated.py`), so they exist only for the development
  baseline.
- C1b applies only to component and interface fields, as in the malformed
  references of the old TARA. Asset, damage and connection fields are not
  C1b sites.
- C1 covers only fields that hold item-definition IDs. C2 covers
  references into another scenario, and C5 the critical attack path.
- IDs inside free text are not edited or checked.
- Validation checks M-tier rules only. It cannot detect a case that also
  contains an unintended L-tier defect. Whether a hand-written patch or an
  `I2` or `I3` entry really holds the defect its label names is up to the
  author and the cross-check.
- The `I2` and `I3` entries exist only for the development baseline, and
  for few scenarios: some scenarios have no excluded path or protection that
  fits their attack, and their wording was drafted for the project, not
  taken from a real TARA. `TS-BRK-01` has none, because a plausible score
  for its pedal-frame step would be below the tree minimum.
- A new step gets no cybersecurity goal or requirement. In `TS-OTA-03` the
  goal `CG-OTA-03` covers only cloud support access, so the two new steps
  there have no treatment. This adds no M violation, but a reviewer may
  report it.

- A rationale counts as missing only when it is empty or a word of the
  fixed list in ADR 0001, such as `TBD`. Text such as "To be determined
  later" passes both the validator and the rule-based reviewer.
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
- The BBW TARA at `05c511e` still cites item definition version 1.1.0, while
  the item definition is 1.1.1 (known issue B9). A finding on
  `tara_metadata.item_definition_version` counts as a known issue.
- Cases of `5ed3ae1` have B1 on `AT-BRK-02-B2`. Matching ignores the field,
  so in such cases the B1 finding counts as detecting any `contradiction`
  defect on that node. Generate new cases from `05c511e`.

Cross-check:

- The annotators are two LLMs and there is one human author. The report
  must say so.
- Both annotators fit on an L4 with a 32k context
  ([smoke-run checklist](experiments/minerva/annotators-smoke-run.md)), but
  Mistral is slow there, so the cross-check ran it on an L40S.
- The annotator prompt starts as a copy of the reviewer A prompt. It is a
  separate file so that tuning reviewer A on dev does not change it.
- Each in-scope case may hold one defect. A case with an S- or L-tier
  defect next to another defect is refused.
