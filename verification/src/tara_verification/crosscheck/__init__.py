"""Cross-check of the labels that no program can verify.

Two annotator models from different families label the in-scope cases
blind, each on its own. Each annotation is matched to the label by the
evaluation rules. A case goes to the author when any annotator disagrees or
gives no valid result. The author decides keep, change or drop.

Scope (see targets.py): cases whose defect is tier S or L, except C7, and
benign cases written by hand (benign patches). M-tier labels are guaranteed
by the validator; C7 and score-only benign cases follow fixed phrase tables.

Steps:

1. export: write the blind bundle, a split-like directory with only the
   in-scope cases, each with its own context. No label, manifest or split
   name enters it.
2. annotate: run one annotator model on the bundle. This is the LLM
   reviewer runner with the fixed annotator prompt and no second request
   after an invalid answer.
3. compare: match both runs against the labels, write crosscheck.jsonl
   (one row per case) and summary.json (agreement, Cohen's kappa, Gwet's
   AC1, the 2x2 match table and the author's decisions).

The annotators are not reviewers under evaluation; this package may read
labels, the reviewers may not.
"""
