# Frozen configurations for the test split

Date: 2026-12-28, at the end of the improvement phase
([ADR 0005](../decisions/0005-decomposed-reviewer.md)). Nothing here has been
run on test. Test results never change a rule, filter, prompt or parameter (ADR
0002).

This freeze adds the full configuration of the improvement phase. The freeze of
step 10 is kept unchanged as [Part 2](#part-2-freeze-of-step-10-2026-12-26); its
main configuration is the baseline here.

## Part 1: configurations to run on test

| # | Configuration | Composition | Model runs |
|---|---|---|---|
| T1 | Rules alone | rule reviewer | none |
| T2 | Gemma, step 10 (H1 + b2) | rules + (A v1 -> F1 + F3a -> b2 -> F2) | A, B (Gemma) |
| T3 | **Full configuration (main)** | rules + (four checkers -> overlap rule -> F1 + F3a -> B b3 -> F2) | checkers (Qwen3.6-35B-A3B), B (Qwen3.8-27B) |

- T2 is configuration 6 of Part 2, and T1 is configuration 1. Configurations 2
  to 5 of Part 2 are not planned; they need no further model run.
- Each model run happens **once** on test. All three configurations are
  reported, whatever the result.
- The rule run is shared by all three.

### One run per configuration

The code of T3 refused the test split until 2026-12-28. Step 0 of
[step 11](2026-12-28-step11-test-plan.md) opened it, approved by the author, and
Part 1 was frozen again.

- `split_ledger.py` registers T1, T2 and T3 with their run IDs in
  `docs/experiments/test-runs.json`. Each can be registered once, and each named
  run can be planned once.
- T1 and T2 run on test only through `stage_test.py`, which registers the run and
  then calls the unchanged code of step 10. T3 runs through
  `stage_d.py --test-config T3`, which also compares the checkers and model
  configs with this file. Calling `minerva/stage.py` directly for test is not
  allowed; `report_d.py` refuses a run that the ledger does not hold.
- The change opens the split and nothing else. Proof with the changed code, on v1
  dev, tune and holdout: the requests and plans of the four checkers and of B b3
  are equal (15 of 15 runs), the case files from the stored answers are equal byte
  for byte, and the reports of T2 and T3 give the same numbers (6 of 6). For
  holdout only the equality was printed. `report_d.py` also gives the precision
  with and without clean cases now.

### Prompts

| File (under `src/tara_verification/review/llm/prompts/`) | Used by | SHA-256 |
|---|---|---|
| `reviewer_d.feasibility.v3.system.txt` | T3 | `4b0e67dfe2c4b4ba56e7c9ba1a944ca44c893d85c8517f53b31fc37dc583a876` |
| `reviewer_d.claim.v2.system.txt` | T3 | `36d2c79dd67721a624c95c0125790d2dfec97168beefb1e0bd6b54f7d23454ab` |
| `reviewer_d.rationale.v1.system.txt` | T3 | `2d4a4f6463e160be8f3e256db4c8fb189ff7d0374ef488ecae664a8d5c56b309` |
| `reviewer_d.control.v1.system.txt` | T3 | `457a1717b07d1337d27942d539e1c4e3a48c86f68e1c274a9716805bb2f63208` |
| `reviewer_b.v3.system.txt` (b3) | T3 | `b6174793eb6ba9a99378bf21c85de9eb0bafc6224923e79adb853a2aef0a9ddc` |
| `reviewer_a.system.txt` (v1) | T2 | `70e1b4e719862c3ae97ffb1416b54c8d73b439626392bfc0d90fea2989fcb20c` |
| `reviewer_b.v2.system.txt` (b2) | T2 | `6e658ece9ae6b57f2a614d036206394fc9e3cc875d4b71500054bd288791dea4` |

### Model configs

| File (under `configs/`) | Used by | Thinking budget / `max_tokens` | SHA-256 |
|---|---|---|---|
| `minerva-qwen3.6-35b-a3b-d.json` | T3, feasibility | 4096 / 6144 | `cf5c7f8114a6a7f1b0a1f1a2ec5e34bcacf1530d41ddd60ea96768bf376df74a` |
| `minerva-qwen3.6-35b-a3b-d-b8192.json` | T3, claim, rationale, control | 8192 / 10240 | `f74ae7ca10ee403deea0b87d51efa14e855ef9382941a4d2c6247ff6330d8773` |
| `minerva-qwen3.8-27b-b.json` | T3, B | 4096 / 6144 | `8e51381077521241d6d7e2da4c10acb2e60ee5ddcb146bf9638b332bde6e60d5` |
| `minerva-gemma3-27b.json` | T2, A | none / 4096 | `b465b9c7b76054ffb5571646be4f9ef607ab556626069a99e9bfaa24406360b6` |
| `minerva-gemma3-27b-b.json` | T2, b2 | none / 1024 | `ce6394462471f86fcf35d248c90e422929aced8595146d9d49792c3046ec5819` |

### Model files and serving

| Model | File and revision | SHA-256 |
|---|---|---|
| Qwen3.6-35B-A3B | `Qwen3.6-35B-A3B-Q4_K_M.gguf`, `52f9f9b8052fb9c8b69bba4a95eda0f319ac3d2a` | `f4ffe03c9139e6a905a5d346f77d9fabdd179367c3280dfd005d1e75ca5ed8c8` |
| Qwen3.8-27B | `Qwen3.8-27B-Q4_K_M.gguf`, `04022f64f79dd60cc01a1916a0021683f6bf5a06` | `53c76c79094c8f908c185c12a7b341454be014f18bf43f140c4589890657c8cb` |
| Gemma 3 27B | `gemma-3-27b-it-Q4_K_M.gguf`, `f94c25afed0072339c5fa3b705a7b4222afe5f62` | `edc9aff4d811a285b9157618130b08688b0768d94ee5355b02dc0cb713012e15` |

All use the image
`ghcr.io/ggml-org/llama.cpp@sha256:66444ea1e3ea17bff9338524b0e78004f2507de6e9cc39b2fb02897a1ccd9429`,
one L40S, context 32,768, one slot, temperature 0, seed 295, and the server
arguments of the job scripts below.

### Code

The last code commit is `c27afb7`. Git tree hashes at that commit:

| Tree | Hash |
|---|---|
| `verification/src` | `a15e45d8959cd2d10402c44eb4f3fe85ea632014` |
| `verification/configs` | `dcfeac18a2edbe38d35227729167eb0f21788858` |
| `verification/experiments/minerva` | `1df819e90ab91bdfc46912b0f6182fae59512ba3` |
| `verification/experiments/decomposed` | `3b5e43e53c60bac97aa9e4f39d2fd340a102a3d7` |
| `verification/src/tara_verification/review/rules` | `e81e6b1c5abede0592de70bf9441604d1295ff5e` |
| `verification/src/tara_verification/evaluation` | `549272c311684946e5a4c94191a7cf85fb814a53` |

The trees of the rules and the evaluation are those of step 10. The first three
trees differ from Part 2 because files were added. **Every module listed in Part
2 still has the hash given there.**

Modules under `src/tara_verification/review/`. "Step 0" marks the files that
were changed or added when the test split was opened.

| Module | Used by | SHA-256 |
|---|---|---|
| `rules/` | T1, T2, T3 | tree hash above |
| `hybrid.py` | T2, T3 | `b892bb8624772fea8cbe5c6567c948ca2fe38a8018f093459bba9ee67366fb42` |
| `evidence.py` | T2, T3 | `f3d61e4e19f62398431e2cf25582627fed7fd0d2b715c6a0b2981b088f3c675b` |
| `evidence_v2.py` | T3 | `3f15bf6135df1670dcd5e33e978107d1fd9a7b73666f8175399b875b53adc156` |
| `layout.py` | T1, T2, T3 | `a7750a8b3689ea303c35286534452d4495244f3d1876112e302f1306a7f15581` |
| `run_record.py` | T1, T2, T3 | `00811d7fb01f9a0e863edaf206b2edeafbe54bf3c4b88933db6abc5b3b3be672` |
| `llm/postfilter.py` | T2, T3 | `1055c36ce42934c44359ba0e78ef47f0c2fd72f9cd24db2b57774ff42894004f` |
| `llm/client.py` | T2, T3 | `02e24381274af096a15eb62707d96c292aca29a4421a1ff111f0ca0fa366b8dc` |
| `llm/reviewer_a.py` | T2; T3 (shared functions) | `ee2001b42e157b7c7773df614cbbdf2d0bd6f0e892d107700a2093c0ed9e277c` |
| `llm/reviewer_b.py` | T2; T3 (shared functions) | `0e28682e5dae36ae69eaf493161d06dad7de9ca2a65779fdd7a6b347258c188c` |
| `llm/__main__.py` | T2 | `376f9ea36823e9eb63233fb83f28c06f7ac1bfb49122a43f25704bba13f2d489` |
| `llm/verify.py` | T2 | `51f07e30a32d47d9cb5073f09eff203e0ee258b36197335adf229136fc0677dc` |
| `llm/reviewer_d.py` (step 0) | T3 | `f102b13b037ad4167b3487978b092158d5cefda8f0e3d694d0a8f4a09fddc502` |
| `llm/reviewer_b_scoped.py` (step 0) | T3 | `c80a13bbd3f750198bde6cbb2d5187a2f239c8e9bba77439df41c7782e92ea09` |
| `llm/split_ledger.py` (step 0, new) | T1, T2, T3 | `964b01587bbcfb7a71a581d5ecf9d1444a84fb17db6a0351392c2f051c640733` |
| `llm/units.py` | T3 | `59ae63e9dd0d6d226ef502fa39b51ad609a8bcc433cdba55d5cc07e1e71f3aab` |
| `llm/answers.py` | T3 | `5bede18b52d373a475633102a85821f3fa0bb1d7e6f216f0263689152a60ba33` |
| `llm/request_config.py` | T3 | `c62afe7dad244184c733e55754ee4c5a485e07e28bb989a45562f7f0e1c89a84` |
| `llm/combine.py` | T3 | `9f5b525802dda027d5e8c6022242291792c4762e08d64bd3a3c665a716b1b011` |

Scripts under `experiments/`:

| Script | Used by | SHA-256 |
|---|---|---|
| `minerva/stage.py` | T2, T3 (label check) | `c8148c55a8d4d2e6fca1c4707325b83514d6dddd2ad0efeb924757a787cfd1f5` |
| `minerva/job.sh` | T2 | `b0f5bf76106f7ba2b9e4eb5720521efd51a212c32cba63f5b989e123f0a8a0de` |
| `decomposed/job.sh` | T3 | `3e63eb1a5c9c7758feed03967e730722bbe36fb2553a1054c01b66c5faa7c17b` |
| `decomposed/stage_d.py` (step 0) | T3 | `d93c643078fda6b5f4f63af7fca3539e8fd17c74955a939bb5d6812b3e8ea35a` |
| `decomposed/stage_test.py` (step 0, new) | T1, T2 | `ab57b957fd67db3cb3078a8c39fc267ecffeefb9990ad40d6f4255e643b643a7` |
| `decomposed/report_d.py` (step 0) | metrics of all three | `2ad3e000f918d2c75bebc5618720f8dda9f06b1d1a2faccfce3e5a8e3e031e11` |

The dataset is v1, as in Part 2, manifest SHA-256
`b3f5e8d254df85349deda9a0f85b3ccca366343bc2d702d690bd5c519caa3949`.

### Parameters of T3

| Step | Parameters |
|---|---|
| Checkers | `feasibility=v3,claim=v2,rationale=v1,control=v1`; one retry for an invalid answer; at most one finding per checker and object |
| Overlap rule | `combine.py --overlap infeasible` |
| Post-filter | `--filters F1,F3a`, filter version 1 |
| Reviewer B | prompt `b3`, one request per distinct finding, one retry; evidence rules and decisions of `reviewer_b.py` v2 |
| F2 and duplicate key | as in Part 2, applied by `hybrid.py` |

The parameters of T1 and T2 are in Part 2.

### Failed jobs

The three rules of Part 2 hold for all runs:

1. **No answer yet when the job fails:** submit the same bundle again, with the
   same run ID. This includes a model that hangs while loading: cancel the job
   and note the node.
2. **Interrupted partway for an infrastructure reason:** continue the same run
   with the missing requests only.
3. **Anything else, including a disappointing result:** nothing is run again.
   Report to the author first.

Record the job IDs and the reason in each case.

- **T3 supports rule 2.** Every answer is stored on its own. `assemble` takes over
  the answers of the interrupted job and gives the number of missing ones, and
  `stage_d.py --reuse-plans` stages only these.
- **T2 does not** (the limits in Part 2 are not solved). An interrupted job of T2
  is handled as rule 3.
- An answer that is still invalid after the retry counts as invalid. It is not
  asked for again.

## Part 2: freeze of step 10 (2026-12-26)

The text of the first freeze, unchanged except for the heading levels.

Date: 2026-12-26. Step 10 ends with this freeze
([ADR 0004](../decisions/0004-reviewer-b-and-hybrid.md)). Nothing here has
been run on test. Test results never change a rule, filter, prompt or
parameter (ADR 0002).

### Configurations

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

### Prompts and model configs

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

### Code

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

### Parameters

| Step | Parameters |
|---|---|
| Post-filter after A | `--filters F1,F3a`, filter version 1, free-text threshold `ITEM_PROSE_WORDS` = 4 |
| Reviewer B | one call per finding, one retry, B's evidence verified by decision B2 of the [design](2026-12-17-reviewer-b-design.md) |
| F2 | applied by `hybrid.py` only, filter version 1, `contradiction` only |
| Duplicate key | `(scenario_id, object_id, category, field)`, fields without list indices, fallback to three parts for an empty field; the rule finding stays |

The rule reviewer and the evaluation have no parameters to set.

### Order of the runs

1. Rules: `python -m tara_verification.review.rules`.
2. A: `stage.py --split test --prompt-version v1`, then one Minerva job.
3. Post-filter, local: `python -m tara_verification.review.llm.postfilter`.
4. B: `stage.py --split test --source-run <run of step 3>
   --config verification/configs/minerva-gemma3-27b-b.json
   --prompt-version v2`, then one Minerva job.
5. H1, local: `python -m tara_verification.review.hybrid`, once with the run
   of step 3 (ablation) and once with the run of step 4.
6. Evaluate all six runs.

### Checks made before the freeze (dev only)

- The committed code reproduces the findings and evidence of
  `…-t2-f13a`, `…-t2-f13a-h1`, `…-t2b2-r1-h1` and `rules-v1-dev` exactly.
  This matters for `…-t2-f13a`, which was first made before its code was
  committed.
- The code builds the same requests as those recorded in run t2 (43 cases)
  and in run t2b2-r1 (81 findings), with identical messages and parameters.
- t2 and t2b2-r1 used the same weights, image and server arguments.
- The datasets, the injector, the rule reviewer, the evaluation, `shared/` and
  `infrastructure/` have not changed since the dataset freeze (`e593d2b`).

### Failed jobs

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

#### Limits of the frozen code for rule 2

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
