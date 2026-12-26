# Frozen configurations for the test split

Date: 2026-12-26. Step 10 ends with this freeze
([ADR 0004](../decisions/0004-reviewer-b-and-hybrid.md)). Nothing here has
been run on test. Test results never change a rule, filter, prompt or
parameter (ADR 0002).

## Configurations

| # | Configuration | Composition | Model runs used |
|---|---|---|---|
| 1 | Rules | rule reviewer | none |
| 2 | A v1 | A, prompt v1 | A |
| 3 | A v1 + F | 2 → F1 + F3a | A |
| 4 | A v1 + F + b2 | 3 → B, prompt v2 | A, B |
| 5 | H1 ablation | 1 + (3 → F2) | A |
| 6 | **H1 + b2 (main)** | 1 + (4 → F2) | A, B |

**A and B each run once on test.** B checks the output of configuration 3.
The other configurations are composed locally from these two runs and the
rule run, without further model calls. All six are reported, whatever the
result. The main view of the evaluation is the headline.

## Prompts and model configs

| File (under `verification/`) | Used by | SHA-256 |
|---|---|---|
| `src/tara_verification/review/llm/prompts/reviewer_a.system.txt` (`--prompt-version v1`) | 2–6 | `70e1b4e719862c3ae97ffb1416b54c8d73b439626392bfc0d90fea2989fcb20c` |
| `src/tara_verification/review/llm/prompts/reviewer_b.v2.system.txt` (`--prompt-version v2`) | 4, 6 | `6e658ece9ae6b57f2a614d036206394fc9e3cc875d4b71500054bd288791dea4` |
| `configs/minerva-gemma3-27b.json` (A, `max_tokens` 4096) | 2–6 | `b465b9c7b76054ffb5571646be4f9ef607ab556626069a99e9bfaa24406360b6` |
| `configs/minerva-gemma3-27b-b.json` (B, `max_tokens` 1024) | 4, 6 | `ce6394462471f86fcf35d248c90e422929aced8595146d9d49792c3046ec5819` |

The default prompt version of B is v1, so `--prompt-version v2` must be given
when B is staged.

Serving, for A and B:
- Weights: `gemma-3-27b-it-Q4_K_M.gguf`, revision
  `f94c25afed0072339c5fa3b705a7b4222afe5f62`, SHA-256
  `edc9aff4d811a285b9157618130b08688b0768d94ee5355b02dc0cb713012e15`.
- Image: `ghcr.io/ggml-org/llama.cpp@sha256:66444ea1e3ea17bff9338524b0e78004f2507de6e9cc39b2fb02897a1ccd9429`.
- One L40S; server arguments as in `experiments/minerva/job.sh` (context
  32,768, one slot, temperature 0, repeat penalty 1.0). The request also sets
  temperature 0 and seed 295.

## Code

The last code commit is `e3875f6`. Git tree hashes at that commit:

| Tree | Hash |
|---|---|
| `verification/src` | `d72c636e8367550258848c9021cb518a8655f467` |
| `verification/configs` | `902ddf79efa7a37a385bfde2caa90025eb3a33dc` |
| `verification/experiments/minerva` | `3d02cb990d5f2906f71be19fcc3fead487a22e8d` |
| `verification/src/tara_verification/review/rules` | `e81e6b1c5abede0592de70bf9441604d1295ff5e` |
| `verification/src/tara_verification/evaluation` | `549272c311684946e5a4c94191a7cf85fb814a53` |

Check with `git rev-parse HEAD:verification/src`, and so on. Later commits may
change documentation, but not these trees.

Modules under `src/tara_verification/review/`:

| Module | Used by | SHA-256 |
|---|---|---|
| `rules/` | 1, 5, 6 | tree hash above |
| `llm/reviewer_a.py` | 2–6 | `ee2001b42e157b7c7773df614cbbdf2d0bd6f0e892d107700a2093c0ed9e277c` |
| `llm/__main__.py` | 2–6 | `376f9ea36823e9eb63233fb83f28c06f7ac1bfb49122a43f25704bba13f2d489` |
| `llm/client.py` | 2–6 | `02e24381274af096a15eb62707d96c292aca29a4421a1ff111f0ca0fa366b8dc` |
| `llm/postfilter.py` | 3–6 | `1055c36ce42934c44359ba0e78ef47f0c2fd72f9cd24db2b57774ff42894004f` |
| `llm/reviewer_b.py` | 4, 6 | `0e28682e5dae36ae69eaf493161d06dad7de9ca2a65779fdd7a6b347258c188c` |
| `llm/verify.py` | 4, 6 | `51f07e30a32d47d9cb5073f09eff203e0ee258b36197335adf229136fc0677dc` |
| `hybrid.py` | 5, 6 | `b892bb8624772fea8cbe5c6567c948ca2fe38a8018f093459bba9ee67366fb42` |
| `evidence.py` | 2–6 | `f3d61e4e19f62398431e2cf25582627fed7fd0d2b715c6a0b2981b088f3c675b` |
| `layout.py` | 1–6 | `a7750a8b3689ea303c35286534452d4495244f3d1876112e302f1306a7f15581` |
| `run_record.py` | 1–6 | `00811d7fb01f9a0e863edaf206b2edeafbe54bf3c4b88933db6abc5b3b3be672` |

The dataset is v1, manifest SHA-256
`b3f5e8d254df85349deda9a0f85b3ccca366343bc2d702d690bd5c519caa3949`.

## Parameters

| Step | Parameters |
|---|---|
| Post-filter after A | `--filters F1,F3a`, filter version 1, free-text threshold `ITEM_PROSE_WORDS` = 4 |
| Reviewer B | one call per finding, one retry, B's evidence verified by decision B2 of the [design](2026-12-17-reviewer-b-design.md) |
| F2 | applied by `hybrid.py` only, filter version 1, `contradiction` only |
| Duplicate key | `(scenario_id, object_id, category, field)`, fields without list indices, fallback to three parts for an empty field; the rule finding stays |

The rule reviewer and the evaluation have no parameters to set.

## Order of the runs

1. Rules: `python -m tara_verification.review.rules`.
2. A: `stage.py --split test --prompt-version v1`, then one Minerva job.
3. Post-filter, local: `python -m tara_verification.review.llm.postfilter`.
4. B: `stage.py --split test --source-run <run of step 3>
   --config verification/configs/minerva-gemma3-27b-b.json
   --prompt-version v2`, then one Minerva job.
5. H1, local: `python -m tara_verification.review.hybrid`, once with the run
   of step 3 (ablation) and once with the run of step 4.
6. Evaluate all six runs.

## Checks made before the freeze (dev only)

- The committed code reproduces the findings and evidence of
  `…-t2-f13a`, `…-t2-f13a-h1`, `…-t2b2-r1-h1` and `rules-v1-dev` exactly.
  This matters for `…-t2-f13a`, which was first made before its code was
  committed.
- The code builds the same requests as those recorded in run t2 (43 cases)
  and in run t2b2-r1 (81 findings), with identical messages and parameters.
- t2 and t2b2-r1 used the same weights, image and server arguments.
- The datasets, the injector, the rule reviewer, the evaluation, `shared/` and
  `infrastructure/` have not changed since the dataset freeze (`e593d2b`).

## Failed jobs

"A and B each run once on test" means the following (decided by the author on
2026-12-26):

1. **The job fails before the model gives any answer** (the model does not
   load, a node problem, and so on): resubmit the same bundle unchanged, with
   the same run ID. Record the job IDs and the reason of the failure.
2. **The job is interrupted partway for an infrastructure reason** (time
   limit, node failure): continue the same run with `--resume`, for the
   unfinished cases only. Finished cases are not run again. Record the
   interruption, the job IDs and the cases that the second job ran.
3. **Anything else, including a disappointing result:** nothing is run again.
   Report to the author first.

### Limits of the frozen code for rule 2

Found when the rules were written, by reading the code. None matters unless
a job is interrupted.

- `job.sh` does not pass `--resume`, and `stage.py` does not stage a partial
  run. Rule 2 needs a change to `experiments/minerva` first.
- A finished case of A with the status `invalid_output` is asked again on
  `--resume` when `retry_invalid` is on, the default. This breaks rule 2.
- If the model server dies while B is running, the remaining findings become
  `b_error` and their cases are still marked `complete`. `--resume` then
  skips them, although they were never checked.

Until this is solved, an interrupted job is handled as rule 3: report first.
