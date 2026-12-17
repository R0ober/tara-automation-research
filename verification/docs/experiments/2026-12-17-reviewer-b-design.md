# Reviewer B (verifier): design draft

Date: 2026-12-17. Step 10, design of reviewer B (CLAUDE.md 4.4). Status:
accepted on 2026-12-17, with the author's decisions below. ADR 0004 will hold the final
design.

## Purpose

B checks the findings of a reviewer A run one by one. Its job is to remove
false positives while keeping recall. B makes one model call per finding and
answers `keep`, `drop` or `recategorize`. It never adds a finding.

## Input and output

Input:
- an A run directory: `config.json`, and per case `findings.json`,
  `evidence.json` and `status.json`. The A run may be post-filtered (for
  example `-f13a`).
- the split directory that A reviewed. B checks the TARA hashes against the
  A run's `input_hashes`, as the post-filter does.

B reads the split through `reviewer_a.load_split`, so it refuses `labels/`
paths and directories that hold a `manifest.json`.

Output: a new run directory in the A format, so evaluation needs no change.
- `config.json`:
  - `reviewer: "llm_b"`;
  - `source_run_id`, the A run ID;
  - B's model config and its SHA-256;
  - `prompt` with the path, version and SHA-256 of `reviewer_b.system.txt`;
  - the input hashes, code commit and runtime.
- `cases/<id>/findings.json`: the findings kept or recategorized. The
  location and claim are A's. The category is B's (unchanged for `keep`).
  The evidence is B's verified evidence.
- `cases/<id>/evidence.json`: B's evidence resolved again by `evidence.py`.
- `cases/<id>/status.json`: A's status, plus B's calls, tokens, latency and
  counts per decision.
- `cases/<id>/verdicts.json`: one record per A finding. It holds A's finding
  and index, the request and raw response, the parsed decision, B's evidence
  with its resolution, the effective decision (see below), the tokens and
  the latency.
- `summary.json`: per-decision counts, plus tokens and time for the whole
  run.

## B's answer

One JSON object, enforced by `response_format` as for A:

```json
{"decision": "keep" | "drop" | "recategorize",
 "category": "contradiction" | "infeasible" | "unsupported",
 "evidence": [ /* the same evidence item format as A */ ],
 "reason": "one or two sentences"}
```

From the parsed answer to the effective decision:
- `drop` stays `drop`. Evidence is optional.
- `keep` and `recategorize` need evidence that `evidence.py` can verify.
  - If verification fails, the effective decision is `drop_unverified`,
    recorded as such.
  - What counts as verified is decision B2 below.
- `recategorize` must name a category different from A's. If it names the
  same one, it counts as `keep`.
- If B's output is invalid after one retry (the retry logic of A), the
  effective decision is decision B3 below.

## Prompt `reviewer_b.system.txt` (outline; written after the decisions)

- Role: check one finding of another reviewer against the three documents.
  When the evidence is insufficient, drop it.
- The three category definitions of A v2, with its precondition rule,
  search-first rule and both-sides rule.
- A procedure per category:
  - contradiction: quote both sides, and re-compute any number from the
    methodology table;
  - infeasible: find and quote the sentence that excludes the step; if there
    is none, drop;
  - unsupported: search both documents for the fact; if they state it, drop;
    otherwise quote the TARA's assertion and any "not specified" text.
- The "Not defects" list of A v2 (null open scenarios, preconditions, values
  that agree with the methodology, correct arithmetic).
- `recategorize` only when the defect is real but in another category, with
  evidence for the new one.
- The same leak rules as A: no operator codes, label words, count hints,
  dataset values or system-specific examples. `test_prompt_no_leak.py`
  covers the new file.

## Question 1: how much context per call

Measured on v1 dev, in tokens (characters / 3.5 × 0.933, the ratio of
server-counted to estimated tokens in t2):

| Part | Mean | Max |
|---|---|---|
| TARA | 7,213 | 8,152 |
| Item definition | 6,725 | 7,524 |
| Functional specification | 4,667 | 5,215 |
| `tara_metadata` (methodology) | 679 | 692 |
| One threat scenario | 1,417 | 1,826 |
| One A finding (JSON) | 189 | 400 |
| B system prompt (estimate, like A v2) | ~2,800 | |

Speed of the t2 server (L40S, Gemma 3 27B Q4_K_M, from `server.log`):
- prefill is about 2,900 tokens/s;
- decode is about 34 tokens/s;
- the model loads in 66 s.

Decode dominates the time. In t2, prefill took 7.6 s and decode 21 s per
call. B's answer is short: about 250 tokens (decision, 1–3 evidence items,
reason), or 400 for a long one. At 34 tokens/s that is 7.4 s or 11.8 s.

| Option | Context per call | Prompt tokens (mean / max) | s per call (250 / 400 out) | ~130 findings (t2, 132) | ~81 findings (t2 + F1 + F3a) |
|---|---|---|---|---|---|
| **A. Full documents** | B prompt + item definition + specification + whole TARA + the finding | ~21,400 / ~24,200 | 14.8 / 19.2 | 33 / 42 min | 20 / 26 min |
| B. Focused, full specification | B prompt + methodology + the finding's scenario (or the metadata) + the item-definition objects the scenario references (components, interfaces, asset) + the whole specification | ~12,000 / ~14,000 | 11.5 / 15.9 | 25 / 35 min | 16 / 21 min |
| C. Focused, specification excerpts | as B, but only the specification paragraphs that mention a referenced ID | ~8,000 / ~10,000 | 10.2 / 14.6 | 22 / 32 min | 14 / 20 min |

Add about 1 minute for loading the model. The run of A v2 itself is about 25
minutes: 43 cases × ~33 s, plus ~0.5 s for the longer prompt.

The ~81 column is the t2 count after F1 + F3a. A v2 + F1 + F3a will
probably give fewer findings, but that is not known before the run, so 81
is the planning number.

CLAUDE.md estimated "more than 1 hour" for option A. That assumed A's ~30 s
per call. Most of those 30 s are A's long answer (~870 tokens, 21 s of
decode), not the prompt.

**Recommendation: option A (full documents).**
- It costs only about 3–4 s more per call than B or C, about 7–9 minutes
  for 130 findings.
- The text that decides P1, P5 and P7 can sit anywhere in the item
  definition or the specification: the sentence that excludes a step, or
  the fact that makes a claim supported. A focused context can drop a true
  finding just because the deciding sentence is outside the excerpt. That
  costs recall, which B must protect.
- Options B and C need code that picks the excerpts, and that code needs its
  own tests and has its own ways to fail.
- Option A puts B on the same input as A.

A side note on prefix caching:
- With full documents and the finding last, all calls on the same case
  share the prefix, so a cache could skip about 21k tokens of prefill per
  call (about 7 s).
- The t2 log shows that llama-server picks the slot by prefix similarity
  (`f_keep ≈ 0.71`) but still prefills the whole prompt every time. Gemma 3
  uses sliding-window attention, and llama.cpp then does not reuse the
  cache unless the server runs with `--swa-full`.
- That flag is a change to the server configuration with more VRAM. It
  would need its own smoke test, so it is not proposed now.
- The order of the message parts (documents first, finding last) is cheap
  and keeps this option open.

## Question 2: does B see the other findings of A on the same case?

**Recommendation: no.** B sees one finding at a time:
- its category, location, claim and evidence;
- optionally, the result of A's evidence check (decision B1).

Reasons:
- Independence. In t2, the same false claim appears up to five times on one
  case (P3, P3b). Seeing the copies would push B toward keeping them all or
  dropping them all.
- Each verdict depends only on the documents and one finding, so a verdict
  is reproducible and attributable.
- Duplicates are already handled by evaluation, so B does not need to see
  them.
- The calls keep the same prefix, which keeps prefix caching possible.

## Question 3: how to run B on Minerva

Option 1, a single job that runs A and then B:
- the model loads once, and no A output is moved between machines;
- the job is about 25 min for A plus 20–42 min for B, below the 2-hour
  limit of `job.sh`.

Option 2, B as its own job, with A's fetched run directory as input:
- every B variant (a new B prompt, B on A v2 with or without the filters)
  reuses the same fixed A run;
- A is not run again, and the A part of every configuration stays the same
  run;
- the cost is one more model load (~1 min) and one more wait in the queue.

**Recommendation: option 2.** A stays fixed and reusable, for H1 as well.
The bundle needs no labels, and this is how it is kept that way:
- New `stage.py --source-run <A run dir>` copies a whitelist only:
  - the A run's `config.json`;
  - per case `findings.json`, `evidence.json` and `status.json`.
- It leaves out:
  - `request.json` and `response.json`, which B does not need and which only
    repeat the documents;
  - `prompt/`;
  - anything else, such as `eval*/`, `metrics.json`, `report.md`, the
    post-filter's `postfilter.json`, a `manifest.json`, or anything under
    `labels/`.
- It checks that the A run's `config.json` names the same split and the
  same TARA hashes as the staged cases.
- The existing `bundle_problems` check runs on the whole bundle and also
  refuses evaluation files, that is any `metrics.json` and any file with a
  top-level `defects` key (the second part it already checks).
- `job.sh` gets a reviewer switch (A or B), read from `run.json`. It also
  passes `--prompt-version` for A, which S5 needs anyway.

A post-filtered A run (for example `-f13a`) can be staged the same way:
`postfilter.json` is left out, and the filtered findings are in
`findings.json`.

## Decisions (accepted)

The author accepted question 1 (option A), question 2 (no other findings),
question 3 (a separate job, whitelist staging) and B1 to B5 as recommended,
with these additions:

- The rules for B2, written out exactly in the implementation:
  - The evidence of a `keep` or `recategorize` is verified if at least one
    item resolves (`evidence.py`) and every item is verified.
  - An item is verified if it resolves, or if it is a "quote" item whose
    quote occurs on token boundaries in its document, although not at the
    cited path. That is a path slip, not an invented quote.
  - An "absent" item that does not resolve is not verified, because the ID
    exists.
- A `recategorize` must also meet the evidence rules of its new category,
  the same rules as in prompt v2, applied to the verified items:
  - contradiction: two different places quoted;
  - infeasible: a "quote" item from the item definition or the
    specification;
  - unsupported: the first item is a TARA quote.
  If the rules are not met, the effective decision is `drop_unverified`.
- The B prompt states the conditions for both outcomes:
  - drop, if the evidence is insufficient or the finding is one of the not
    defects;
  - keep, if the text of the documents supports the defect.
  It reuses the category definitions, methodology, not-defects and ID
  sections of prompt v2 word for word (tested). It passes the prompt leak
  test.

## Limitation: self-verification

B uses the same model as A (Gemma 3 27B, the same quantization and server
settings). B is therefore a self-check: a misreading that A makes, for
example of a precondition or of a signature check, B may make as well. B
can remove findings whose evidence fails a check, or that a second reading
with a narrower task corrects. It cannot be expected to catch the
systematic blind spots it shares with A. A different model as B would test
this. It is out of scope for step 10. ADR 0004 will record the limitation.

## Order in the hybrid reviewer H1

H1 = the rule reviewer + (A v2 → F1 + F3a → B → F2). In detail:

1. A v2 reviews the split.
2. Post-filters F1 and F3a (the stand-alone configuration "A v2 + F").
3. B checks the remaining findings ("A v2 + F + B").
4. F2 removes contradictions that B kept on fields the rule reviewer checks
   in full, if they have no free-text evidence.
5. The rule reviewer's findings are added; see the H1 design (S4).

F2 runs after B, so B's evidence, not A's, decides whether a kept finding
has free-text evidence.

## Decisions asked before implementation (kept for the record)

- **B1.** Should B see A's evidence-resolution flags ("this quote was not
  found in the cited field")?
  - They come from `evidence.py`, contain no label information, and point
    at invented quotes: in t2, 65 of 132 findings have at least one
    unresolved item.
  - Recommendation: yes.
- **B2.** When is the evidence of a `keep` or `recategorize` verified?
  - Recommendation: at least one item resolves, and no item is unresolved
    except a TARA quote at a coarser path.
  - A stricter option: every item resolves. In t2, 49% of A's findings
    would fail that, so it could drop true findings for small quoting slips.
- **B3.** B's output is invalid after a retry.
  - Recommendation: keep A's finding unchanged ("fail open") and record
    `b_invalid`. A B failure must not cost recall unseen, and the count is
    reported.
  - The alternative is to drop it.
- **B4.** Which A run should B check in S5: A v2 raw, or A v2 + F1 + F3a?
  - Recommendation: A v2 + F1 + F3a. It needs fewer calls, and the filters
    only remove what a program can decide. The configuration is then
    "A v2 + F + B".
  - Running B on raw A v2 would also show what B does to the
    program-decidable FPs, at about 1.6 times the time.
- **B5.** The model is Gemma 3 27B, the same as A, with the same server
  settings and a new model config `minerva-gemma3-27b-b.json` with
  `max_tokens` 1024. That is enough for B's answer, and the job stops a
  runaway output sooner. Run ID: `gemma3-27b-v1-dev-a2b1-r1` (CLAUDE.md
  4.6).

## Implementation plan (after the decisions; one commit per step)

1. `review/llm/reviewer_b.py` and the `review/llm/prompts/reviewer_b.system.txt`
   prompt: request building, parsing, effective decisions, run writing, and
   resume like A.
2. Fake backend tests: every decision path, invalid output, verification
   failure, input-hash mismatch, labels refused, and evaluation reading the
   output.
3. Command line `python -m tara_verification.review.llm.verify --source-run
   ... --split-dir ... --config ... --run-id ...`.
4. README section.
5. `stage.py --source-run` and the `job.sh` switch, with tests (needed for
   S5).
