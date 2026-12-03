---
description: Run the real NVD snapshot maintenance experiment
---
Call the `tara_maintenance` tool exactly once with these literal arguments:

- `config_path`: `config/maintenance.example.json`
- `changes_path`: `experiments/datasets/nvd-bbw/changes.json`
- `output_path`: `output/nvd-pi-report.json`
- `inventory_mode`: `open`

These are real NVD records, not the synthetic `examples/changes.json` file. Do
not use `config/maintenance.json` or `data/changes.json` for this command.

The explicit open inventory mode preserves unknown applicability for absent
software. Interpret `configuration_evaluation` operators and platform matches;
only positive vulnerable witnesses establish affected components.

The returned tool result is sufficient for the response even when detailed
evidence is compacted. Never call the tool a second time for verification,
formatting, or additional evidence. Use the complete-report path for omitted
details instead of rerunning the analysis.

After the tool returns:

1. Give exactly one Markdown table containing all eight CVEs, with columns
   `change_id`, `subject`, `decision`, and `key_evidence`. Copy identifiers,
   decisions, and `matched_by` values verbatim. Never convert `unresolved` into
   `no_review`.
2. Prefer concise product, component, version-range, and witness evidence over
   long CPE lists. Include a CPE only when copying its complete string verbatim;
   never abbreviate it with ellipses, omit trailing fields, or reconstruct a
   partial CPE.
3. Do not claim that a CVE has an existing TARA reference unless that evidence
   is present. Describe version exclusions as applying to the supplied software
   version, not as proof that the entire item is unaffected.
4. The response must contain only the table and one sentence stating the
   complete report path returned by the tool. Do not discuss output truncation
   unless the tool explicitly reports that truncation occurred.
5. Do not add other sections, tool-call counts, corrections, alternatives,
   editorial comments, risk ratings, or unsupported claims.
