# Hybrid reviewer H1 (and H2): design draft

Date: 2026-12-17. Step 10, design of the hybrid reviewer (CLAUDE.md 4.5).
Status: accepted on 2026-12-17 with the decisions below; implemented in
`review/hybrid.py`. ADR 0004 will hold the
final design.

## Purpose

The rule reviewer finds every M-tier defect of dev (39/39) with no false
positive, and no L-tier defect (0/9). The LLM reviewer is needed for the L
tier, and its false positives fall mostly on text-reading errors. H1 merges
the two:
- the rule reviewer covers the fields it checks in full;
- the LLM covers everything else.

H1 is a purely local composition of two existing runs and makes no model
call.

## Composition (fixed order)

H1 = the rule reviewer + (A v2 → F1 + F3a → B → F2):

1. Rule reviewer run on the split (`python -m tara_verification.review.rules`).
2. LLM side: A v2 run, then post-filters F1 and F3a, then reviewer B. This is
   the stand-alone configuration "A v2 + F + B".
3. H1 applies F2 to the LLM side: it drops contradictions on fields the rule
   reviewer checks in full, if they have no free-text evidence. F2 runs after
   B, so B's evidence decides.
4. H1 adds the rule findings and the remaining LLM findings. An LLM finding
   with the same `(scenario_id, object_id, category, field)` as a rule
   finding of the same case is dropped as a duplicate, and the rule finding
   stays. The fields are compared without list indices. An LLM finding with
   an empty field falls back to `(scenario_id, object_id, category)`.

Why the field is part of the duplicate key (decision of the author):
- Deduplication brings no gain in the metrics. Evaluation counts an extra
  match on a detected defect as a duplicate, not as an FP.
- A key without the field can lose recall. When one object carries an M-tier
  and an L-tier defect of the same category, the L-tier finding of the LLM
  would be removed as a "duplicate" of the rule finding. An example is a C3
  score and a C7 rationale on the same node of a triple case.
- With the field, only a finding that repeats the rule finding on the same
  field is removed.

The rule engine merges its own findings on `(category, scenario_id,
object_id)` and keeps the field of the first symptom. A rule finding
therefore names one field, even when it reports several symptoms of one
object.

Ablation (decision H-b, accepted): "H1 without B" = rules + (A v2 → F1 +
F3a → F2), with the same tool and the A v2 + F run as the LLM side. It is
reported next to H1 and needs no model call.

## Tool

`review/hybrid.py`, command line:

```bash
python -m tara_verification.review.hybrid \
  --rules-run verification/runs/<rules_run_id> \
  --llm-run verification/runs/<llm_run_id> \
  --split-dir verification/datasets/v1/dev \
  --run-id <h1_run_id> --runs-dir verification/runs/hybrid
```

Checks:
- Both runs have the same cases and, per case, the same `tara.json` hash.
- The split's TARA files match those hashes.
- The rule run's reviewer is `rules`.
- The LLM run is not an annotator run and has not been through F2 already
  (its `postfilter` block, or that of its source run, does not list F2). F2
  is applied once, by H1.

The split is read through `reviewer_a.load_split`, so labels and manifests
are refused. H1 needs the split only to check the hashes and to resolve the
evidence of the merged findings; F2 itself does not read the TARA.

Output: a standard run directory.
- `config.json`:
  - `reviewer: "hybrid_h1"`;
  - the rule run ID and the LLM run ID;
  - the LLM chain, copied from the LLM run's config: the prompts and their
    SHA-256, the post-filters and the B run;
  - the F2 filter version;
  - the code commit.
- `cases/<id>/findings.json`: the rule findings first, then the kept LLM
  findings.
- `cases/<id>/evidence.json`: the evidence resolution of each source run,
  copied.
- `cases/<id>/status.json`:
  - `status` is `ok` only if both sides are `ok`, otherwise the worse of the
    two;
  - tokens, calls and latency come from the LLM side, so the report shows the
    model cost;
  - counts per source: rule findings, LLM findings dropped by F2, LLM
    duplicates and LLM findings kept.
- `hybrid.json`: per case, the source of every output finding (`rules` or
  `llm` with its index in the LLM run), plus the LLM findings dropped by F2
  or as duplicates, with the reason.

Evaluation needs no change. The TP and FP split by source is computed from
`hybrid.json` and the evaluation's `metrics.json`, with evaluation code, in
the experiment record.

## Expected effect (projection on t2, not a result)

Inputs: the rule run `rules-v1-dev` and t2 through F1 + F3a + F2
(`gemma3-27b-v1-dev-t2-f123a`, no B, prompt v1).
- With the three-part key, 1 LLM finding was a duplicate of a rule finding:
  the c-4ca6e2 coincidence, which the rule reviewer finds as I1 on the same
  node. With the four-part key it stays, because its field differs
  (`technical_detail` against `target_interface`), and evaluation counts it
  as a duplicate. The result of the tool is in
  [the t2 analysis](2026-12-17-gemma3-27b-v1-dev-t2-analysis.md).
- The LLM side keeps 1 TP (the L-tier c-f5314d), 47 FP and 29 known issues.

The projection is therefore about 40 TP / 47 FP / 8 FN, with M recall 39/39
and L recall 1/9. Every FP comes from the LLM side, so H1's precision is
the LLM side's FP count against the rule reviewer's TPs. The real H1 for S6
uses A v2 + F + B. After confirmation, this projection is run with the
tool, as "H1 on t2".

## H2: rule findings as LLM input

H2 would put the rule reviewer's findings into A's input, say that these are
already checked, and ask A to look for the defects that need the text to be
read. That needs a new prompt version and a new Minerva run.

**Recommendation: do not do H2 in step 10. Decide after the A v2 dev run.**
- F2 already makes the division of work in H1, deterministically. The
  question H2 answers is whether A finds more L defects when it is told to
  skip the mechanical checks.
- There are only 9 L defects in dev. A difference of one defect is 11
  percentage points, with Wilson intervals wider than any plausible effect.
  H2 cannot be shown to beat H1 on dev.
- It would use a prompt version (v3 of at most v4) and a Minerva run. It
  also makes A's input depend on another reviewer's output, so A would no
  longer be a stand-alone configuration in H2.
- The A v2 run will show whether H2 is worth it. If many A v2 findings,
  after F1 + F3a, sit on mechanical fields (the F2 count), A spends its
  output on what the rules already cover, and H2 might move that effort to
  the L tier. If the F2 count is small, H2 has little to gain.

## Decisions (accepted)

- **H-a.** The duplicate key is `(scenario_id, object_id, category, field)`,
  with the three-part fallback for an empty field. The rule finding is kept.
  The reasons are above.
- **H-b.** "H1 without B" is reported as an ablation.
- **H-c.** H2 is not done in step 10. After the A v2 dev run, the number of
  findings F2 would remove is reported, and H2 is decided then.

## Tests (after confirmation)

The tests use fake runs only:
- The duplicate key: the same object and category is dropped, a different
  category is kept, and the rule finding wins.
- F2 is applied to the LLM side only.
- An LLM run that already went through F2 is refused.
- A case-set or hash mismatch is refused.
- `labels` is refused.
- The status is merged correctly.
- `hybrid.json` records the source of every finding.
- Evaluation reads the output.
