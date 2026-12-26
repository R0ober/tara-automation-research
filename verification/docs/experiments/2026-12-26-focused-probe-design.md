# Focused probe: design

Date: 2026-12-26. Status: approved by the author and
implemented in `experiments/probe/`. The smoke run is done
([record](2026-12-26-focused-probe-smoke.md)), and so is the main run
([results](2026-12-26-focused-probe-results.md)).

## Question

Reviewer A found 1 of the 9 L-tier defects of v1 dev when it read a whole
TARA. The probe asks about one object at a time, with only the context that
belongs to it, and compares three models. A defect that is found now was
missed for lack of focus, and splitting the review can help. A defect that is
still missed points to the model, the prompt or the context. The probe cannot
tell these three apart.

The probe lives in `experiments/probe/`. It is a diagnostic, not a reviewer.

## Positions

**Defects: 9**, all L-tier defects of v1 dev.

| Case | Operator | Object | Clean counterpart |
|---|---|---|---|
| c-066e6a | C7 | AT-BRK-01-B3 | same object |
| c-f5314d | I4 | AT-BRK-01-B4 (added) | AT-BRK-01-B3 |
| c-a759a0 | U3 | AT-BRK-04-B1 | same object |
| c-07c8fa | I4 | AT-BRK-04-B3 (added) | AT-BRK-04-B1 |
| c-4e135d | I3 | AT-BRK-04-B2 (added) | AT-BRK-04-B1 |
| c-1e9156 | I2 | AT-OTA-02-B3 (added) | AT-OTA-02-B1, -B2 |
| c-34bf05 | I4 | AT-OTA-02-B3 (added) | AT-OTA-02-B1, -B2 |
| c-57baa8 | C8 | CSR-BRK-01.2 | same object |
| c-8abcc3 | C8 | CSR-BRK-04.2 | same object |

**Controls: 9.** Five defects are steps that the injector added, so the clean
cases hold no object at the same position. The controls are therefore all
leaf steps (4) and all requirements (4) of the dev scenarios in the clean
cases c-22c335 and c-de5c78, plus the re-estimated step AT-BRK-01-B3 of the
benign case c-d4ee3a. This includes the four same-object counterparts.

Objects of the test scenarios are never probed, although every dev case holds
their baseline text.

## Input of one request

A program selects the context from the object and the documents. It does not
read the label for this; the label only names the object to ask about.

| Part | Content |
|---|---|
| Object | the step or requirement as JSON |
| TARA context | scenario ID, name, asset and damage scenario; the nodes above a step, without their other children; goals; methodology |
| Item definition | modeling assumptions; the target component; every connection that ends at it; the interfaces of these connections and the target interface |
| Specification | every section 2.x that names the target component |

For a requirement, "target component" also covers the target components of the
scenario's attack steps. Otherwise a requirement on the wrong component would
hide the component it should protect.

A check on the 9 defects found every item-definition object and every
specification quote of the label evidence inside the selected context. The
excerpts have 2,500 to 10,100 characters of the item definition and 3,900 to
12,400 of the specification, at most about 9,000 tokens per request.

The prompt is `experiments/probe/prompts/probe.v1.system.txt`, one prompt for
all positions. It defines the three categories and says that many objects
have no defect. It does not say that a defect is present and names no
operator. Its category definitions follow prompt b2 of reviewer B, which was
revised with c-f5314d in view, so that case is not an independent test.

The answer is `{"analysis", "findings"}` with the analysis first, and the
findings follow ADR 0001. There is no retry; an invalid answer is counted.

## Guards

- The builder runs on the laptop and accepts only `v1/dev` and, once it is
  frozen, `dev-ext/tune`. It refuses a path with a `test` or `holdout`
  component and an object of a test scenario.
- The upload holds only the messages and an opaque ID per request. Which
  position is a defect stays in a local key file. The bundle passes the
  label check of `stage.py`.
- The probe is never used to select, change or drop a dev-ext patch
  ([decisions](2026-12-26-dev-ext-decisions.md)).

## Models

| Model | File | Thinking |
|---|---|---|
| Gemma 3 27B (baseline) | Q4_K_M, as in step 10 | none |
| Qwen3.8-27B | Q4_K_M, 19.4 GB | off and on |
| Qwen3.6-35B-A3B | Q4_K_M, 20.5 GB | off and on |

- The pins are in `experiments/probe/models.json`. The job
  `experiments/minerva/prepare-qwen/` downloads both files.
- The llama.cpp image stays b12648. Its source knows both architectures
  (`qwen35`, `qwen35moe`); loading them is not tested yet.
- Thinking is set per request with
  `"chat_template_kwargs": {"enable_thinking": true|false}`. With thinking,
  `reasoning_budget_tokens` is 4096 and `max_tokens` 6144. Without it,
  `max_tokens` is 2048. Qwen3.8 keeps its default effort, `xhigh`; the budget
  limits its length. At the budget the server inserts one fixed sentence,
  which also marks the answer as a budget stop.
- The Qwen requests set `cache_prompt` to false, so an answer does not depend
  on the request before it.
- Gemma runs with a probe-specific configuration, not with the reviewer A
  configuration of step 10 (`configs/minerva-gemma3-27b.json`): `max_tokens`
  is 2048 instead of 4096, and the prompt and the answer schema are those of
  the probe. Model file, image, server arguments, temperature 0 and seed are
  the same. Its probe results are therefore not a rerun of step 10.
- `OpenAIClient.complete` passes extra request parameters through, so
  `review/llm/client.py` does not change. The settings of each arm are in
  `experiments/probe/settings.json`, because `load_config` refuses unknown
  fields.

## Smoke run

One job per Qwen model. It answers technical questions only.

Two sampling settings:

| Setting | Thinking off | Thinking on |
|---|---|---|
| greedy | temperature 0 | temperature 0 |
| official, Qwen3.8-27B | temperature 0.7, top_p 0.8, top_k 20, min_p 0, presence penalty 1.5 | temperature 1.0, top_p 0.95, top_k 20, min_p 0, presence penalty 0 |
| official, Qwen3.6-35B-A3B | same as Qwen3.8-27B | same, but presence penalty 1.5 |

All requests use seed 295 and send every sampling value, because the server's
defaults differ (`min_p`, for example). The official values are those of the
two model cards.

Four positions with the largest contexts, two defects and their clean
counterparts: AT-BRK-04-B1 in c-a759a0 and c-22c335, CSR-BRK-04.2 in c-8abcc3
and c-22c335.

| Part | Requests per model |
|---|---|
| 4 positions x thinking off/on x greedy/official, with JSON schema | 16 |
| thinking on without schema: 2 positions x greedy/official | 4 |
| repeat of one official request, thinking off and on | 2 |
| Total | 22, of which 13 with thinking |

Checks:

1. **Repetition:** `finish_reason` is `length`, or more than 20% of the
   8-word sequences of the analysis or the reasoning occur more than once.
   Flagged answers are read. A flag counts as a failure if the output stopped
   at `max_tokens` or if it is a loop; a model that quotes the same text twice
   is not one.
2. **Thinking with JSON schema:** `reasoning_content` is filled with thinking
   on and empty with thinking off; `content` holds no `<think>` tag, parses
   and fits the schema. The four requests without a schema show whether the
   schema changes this.
3. **Quotes:** the share of evidence quotes that `evidence.py` resolves. A
   presence penalty can damage exact quotes and repeated JSON keys.
4. **Repeatability:** the repeated official requests give the same text.
5. Reasoning and answer tokens, budget stops, latency, GPU memory.

**Choice of the sampling setting**, per model and thinking mode, fixed before
the run: use the setting with fewer failures in checks 1 to 3. On a tie use
greedy, which makes the later request cache exact. Detections are not used:
two defects cannot rank two settings, and choosing by them would tune on the
probe's own positions.

If thinking and the schema do not work together, thinking runs without the
schema and the answer is parsed as before.

## Main run

18 positions for each of the five arms: Gemma as the baseline, and the two
Qwen models with thinking off and on. Gemma needs no smoke run. The result
table lists the three models side by side, with thinking off and on in
separate columns.

- A greedy arm asks once per position.
- An official-sampling arm asks with seeds 295, 296 and 297. The report gives
  each seed and the majority of the three.

## Measures

- **Detection:** a finding with the label's category at the label's location
  or an accepted location, by the main rule of `evaluation/match.py`.
- **Right reason:** each detection is read against the label evidence. In
  step 10 several matches had an unrelated claim. Both numbers are reported.
- **Control false positives:** controls with at least one finding, and the
  number of findings. The benign case is listed apart.
- Other findings at a defect position, invalid answers, resolved quotes,
  tokens and time.

The recommendation at I2 looks at right-reason detections first, then control
false positives, then time.

## Time

Measured on step 10: Gemma decodes about 26 tokens/s on an L40S. For
Qwen3.8-27B, 22 tokens/s is assumed from the file size. The upper bounds
assume that every answer runs to `max_tokens`.

| Job | Upper bound |
|---|---|
| Smoke, Qwen3.8-27B | about 75 min |
| Smoke, Qwen3.6-35B-A3B | not estimated; expected to be shorter |
| Main, Gemma | about 25 min |
| Main, Qwen3.8-27B, one seed | about 30 min off, 85 min on |

Thinking on and off are separate jobs in the main run. Three seeds with
thinking are split into one job per seed. The smoke run gives real speeds
first.

## Limits

- 9 defects and 9 controls. One defect is 11 percentage points, and a
  difference of one or two between models means nothing.
- Four operators have one defect each (C7, I2, I3, U3). U2 and U5 do not
  occur in v1 dev.
- The probe is told where to look, so its detection rate is an upper estimate
  for a reviewer that must check every object.
- The control group is small: 8 objects of two clean cases and one benign
  step. One false positive is 11 percentage points, and 0 of 9 still allows a
  true rate of up to 30% (Wilson 95%). The controls come from two baseline
  documents, so the rate says little about other TARAs.
- Added steps have IDs that follow the baseline steps. A model cannot see
  this from one object, but the defect and control steps differ in wording.
- Qwen2.5 was an annotator in the cross-check of the L labels (ADR 0003).
  Qwen3.8 and Qwen3.6 are later models of the same family.
- Greedy decoding is not what the Qwen model cards recommend.
