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
policy only. The injector calls no model. The same seed gives byte-identical
output.

LLM reviewer A (one model request per case, no checklist, no few-shot
examples) and the evaluation are implemented. They have only been run with
the `fake` backend; no real model has been evaluated yet. The rule-based
reviewer, reviewer B and the hybrid reviewer are not started.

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

Reviewer A (`src/tara_verification/review/`) and evaluation
(`src/tara_verification/evaluation/`):

| Module | Task |
|---|---|
| `review/llm/client.py` | Model config; OpenAI-compatible client (`urllib.request`) and `fake` backend |
| `review/llm/prompts/reviewer_a.system.txt` | System prompt |
| `review/llm/reviewer_a.py` | Build the request, check the context size, call, parse, retry once, write the run record |
| `review/evidence.py` | Check that each evidence quote occurs in the cited field (or that an `absent` ID does not occur) |
| `evaluation/match.py` | Match findings to label defects, duplicates, known issues, location-only matching |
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

## Setup

Python 3.10 or later. The runtime uses only the standard library.

```bash
cd verification
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

## Usage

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

Output:

```
datasets/v0/
  manifest.json             code commit, input hashes, seed, counts, skipped sites, duplicates
  rejected.jsonl            candidates that failed validation, with reasons
  labels/<case_id>.json     ground truth; never give it to a reviewer
  dev/context/              item definition and functional specification
  dev/cases/<case_id>/tara.json
```

Give only `dev/` to a reviewer.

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

### Clean baseline

Export the baseline TARA in the same canonical layout as the cases, then
review it with `--tara-file`. The case ID is the content hash of the file
(`c-717308` for the `bbw` baseline at `5ed3ae1`).

```bash
python -m tara_verification.evaluation.baseline export \
  --system bbw --out verification/datasets/baseline/bbw-5ed3ae1.tara.json
python -m tara_verification.review.llm \
  --split-dir verification/datasets/v0/dev \
  --tara-file verification/datasets/baseline/bbw-5ed3ae1.tara.json \
  --config verification/configs/fake.json --run-id demo-fake-clean
```

### Run record

```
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
`unsupported`.

## Evaluation

```bash
python -m tara_verification.evaluation \
  --labels verification/datasets/v0/labels \
  --run verification/runs/demo-fake --clean-run verification/runs/demo-fake-clean \
  --out verification/runs/demo-fake/eval
```

It writes `metrics.json` and `report.md`: a summary table, tables by
`category`, `tier`, `origin`, `operator` and `scenario_id`, one row per
case, every false positive with its location, claim and evidence result,
and the clean-baseline section.

Matching (ADR 0001), per case, findings in output order:

1. Same category and `(scenario_id, object_id)` equal to the defect location
   or an accepted location: the first such finding is a TP, later ones are
   duplicates (not FP). `field` is not a condition.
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
separately. A clean-baseline run counts as cases without defects; the report
checks that the reviewed file is the canonical baseline.

The known-issue table `evaluation/baseline_issues.json` is keyed by the
SHA-256 of the raw baseline TARA (the label field `base.tara_sha256`), so a
new baseline never uses an old table. Regenerate it after editing
`evaluation/issues.py` or the baseline:

```bash
python -m tara_verification.evaluation.baseline issues
```

## Tests

```bash
cd verification
.venv/bin/python -m pytest -q
```

The tests read the inputs with `git show 5ed3ae1:<path>`. A CI checkout must
therefore include the full history (`fetch-depth: 0`). The tests do not use the
network.

## Known limitations

Reviewer A and evaluation:

- Context size: one v0 case is about 77,000 characters (item definition
  28k, specification 20k, TARA 29k), about 23,700 estimated tokens with the
  prompt. The Minerva `llama.cpp` setup of `maintenance/` defaults to a
  16,384-token context, so every case would fail the context check. A real
  run needs a larger context (decision D4). Documents are never truncated.
- Minerva has no shared model server. `maintenance/experiments/minerva/job.sh`
  starts `llama serve` on a random local port inside the Slurm job, so a
  reviewer run must run in the same job. No job script for the reviewer exists
  yet.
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
