# Run reviewer D on Minerva

Reviewer D asks one question per checker and object
([design](../../docs/experiments/2026-12-27-reviewer-d-design.md)). Planning
and assembly run on the laptop; only the model calls run on Minerva. All
commands run from the repository root. The model files come from
`experiments/minerva/prepare-qwen/`.

1. **Plan and stage.** `stage_d.py` plans each run into
   `verification/runs/decomposed/<run_id>/` and builds the bundle. The bundle
   holds requests without case IDs, and no labels.
2. **Submit** with `infrastructure/minerva/submit.py`.
3. **Fetch** the job's `output/` to `verification/runs/minerva/<bundle_id>/`.
4. **Assemble** each run:

   ```bash
   python -m tara_verification.review.llm.reviewer_d assemble \
     --run-dir verification/runs/decomposed/<run_id> \
     --answers verification/runs/minerva/<bundle_id>/output/runs/<run_id>/answers \
     --runtime-info verification/runs/minerva/<bundle_id>/output/runtime.json
   ```

   With several jobs, give the answers and the runtime file of each.
5. **Evaluate** as for reviewer A. `report_d.py --dataset DATASET --run RUN`
   sorts the false positives into the three classes of the design. For a
   holdout dataset it prints totals only and needs `--holdout-look N`; do not
   run the evaluation command there, because its report lists every case.

`--run-checkers RUN_ID=control=v1` gives one run other checkers than
`--checkers`, so one job can answer a run per checker. `--run-config` does the
same for the model config.

`--shard i/n` splits the requests between jobs. If a job is interrupted, run
`assemble` with what it left (it stores the answers and names the number that
is missing), then stage again with `--reuse-plans`.

**Reviewer B** (prompt b3) checks the findings of reviewer D. Join the checker
runs, filter, and plan; then stage with `--reuse-plans`, submit and assemble as
above, with `reviewer_b_scoped` in place of `reviewer_d`:

```bash
python -m tara_verification.review.llm.combine --run RUN --run RUN ... \
  --overlap both --run-id ID --runs-dir verification/runs/decomposed
python -m tara_verification.review.llm.postfilter --run RUN --split-dir SPLIT \
  --filters F1,F3a --run-id ID --runs-dir verification/runs/decomposed
python -m tara_verification.review.llm.reviewer_b_scoped plan --source RUN \
  --split-dir SPLIT --config verification/configs/minerva-qwen3.8-27b-b.json --run-dir RUN
```

A holdout split needs `--holdout-look N`. Each number works once. One call of
`stage_d.py` registers the look for all its runs; `--look-run ID` adds runs that
are staged elsewhere. The looks are recorded in `docs/experiments/holdout-looks.json`.
