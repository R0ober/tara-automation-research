# Changelog

All notable changes to the maintenance subproject are documented here. The
repository identifies experiment code by Git commit rather than release
version.

## Unreleased

### Added

- KEV and EPSS enrichment loaders with frozen-snapshot provenance, and an
  opt-in enrichment layer on `evaluate_changes`. Presence of a KEV listing is an
  annotation; only an `absent -> present` transition with positive applicability
  and an on-target TARA reference changes a decision.
- Machine-readable `rationale_class` and a deterministic `priority_order` view,
  emitted only when enrichment inputs are supplied.
- NVD `weaknesses` are preserved in converted changes and in the tracked
  eight-record change set.
- Enrichment dataset fetch/check and mapping-table build scripts, sibling KEV
  manifests (complete current and documented synthetic previous), and
  dataset-manifest hash verification.
- `evidence.enrichment.sources` distinguishes raw artifact hashes from derived
  `table_sha256` values; `kev.cisa_disagreement` reports NVD/KEV lag without
  overwriting either statement.
- The four-configuration ablation keeps B/KEV-EPSS free of relationship
  context and reports per-configuration path coverage.
- Deterministic vulnerability and component-change triage baseline.
- Component-ID and exact-CPE matching against the reference architecture.
- Existing-CVE detection and related TARA attack-tree evidence.
- Three-way decisions: `review_required`, `no_review`, and `unresolved`.
- Machine-readable JSON reports with stable ordering and summary counts.
- Standalone command-line interface and Python API with input validation.
- Pi 1.5.2 extension with a typed `tara_maintenance` custom tool, safe Python
  subprocess adapter, report truncation, and reusable `/tara-maintenance`
  prompt template.
- Editable-install Python environment, idempotent bootstrap script, and Pi
  launcher that loads local shell configuration.
- Tracked example configuration and synthetic inputs, separated from ignored
  local configuration, credentials, working data, reports, and `.venv/`.
- Configuration precedence across CLI arguments, `--config`,
  `TARA_MAINTENANCE_CONFIG`, and local defaults.
- Synthetic BBW change set demonstrating all decision outcomes.
- Python unit/reference-data/CLI tests and Node tests for the real Pi runner and
  extension invocation lifecycle.
- Usage, evaluation, limitations, and agent development documentation.
- ADR 0001 for the deterministic baseline and ADR 0002 for the Pi extension.

- Twelve-case labeled synthetic benchmark with decision accuracy, detection
  recall, false-positive rate, unresolved counts, and structural evidence
  support metrics.
- Repeatable DeepSeek/Pi experiment runner and response quality gates.
- Four real NVD snapshots with public-domain provenance, SHA-256 manifest,
  offline converter, converted changes, and manually reviewed labels.
- CPE wildcard/product matching, numeric version ranges, matched-rule evidence,
  unaffected-version handling, and existing-TARA conflict review.
- Repeatable DeepSeek/Pi NVD scenario and roadmap for NVD Boolean semantics,
  incremental updates, independent datasets, and OpenCTI integration.
- Minerva Apptainer container definition, Slurm job script, and `models.json`
  generator for running the Pi maintenance agent against a local `llama.cpp`
  server on Minerva GPUs (`experiments/minerva/`), plus `PI_BIN` launcher
  override support in `scripts/pi.sh`.
- Eight-record real NVD evaluation, including unaffected versions, N/A CPE
  conflicts, and feature-specific Mosquitto preconditions.
- Optional `--tara-output` writer carrying `maintenance_review` in a complete
  TARA copy with real-file round-trip and in-place-write protection.
- Scenario coverage matrix and measured iteration log.
- Implemented NVD configuration-semantics specification with official-schema
  data shape, three-valued logic, evidence contract, and 28 acceptance tests.
- Full NVD configuration preservation and deterministic three-valued evaluation
  with vulnerable/platform witnesses, disqualified evidence, open/closed
  inventory modes, and complete machine-readable applicability evidence.
- Manifest-backed NVD conversion with raw SHA-256 verification, snapshot
  provenance, UUID/index validation, and input-order preservation.
- Configuration-semantics fixtures supporting acceptance tests 1-25 and 27,
  plus ADR 0004; tests 26 and 28 run in `test_nvd.py` and `test_baseline.py`.
- Deterministic previous/current NVD snapshot comparison with strict raw
  provenance, complete CVSS/CISA/description/configuration differences, ordered
  review policies, and versioned `cve_update` before/after evidence.
- `tara-maintenance-nvd-diff`, eight synthetic update snapshot pairs, ADR 0005,
  28 acceptance scenarios, baseline/evaluation integration, reviewed-TARA
  evidence preservation, and update-specific Pi compaction.
- Unified `seal`/`run` evaluation audit pipeline with reproducible dual reports,
  input/output/source hashes, agreement generation, semantic-review worklists,
  and separate original/derived snapshots.
- Completed-sheet migration/conversion keeps pack-v2 inputs traceable and
  produces the label schema accepted by the sealing pipeline.
- Regression/new sample-group metrics and Wilson intervals alongside the
  existing bootstrap diagnostics.

### Changed

- Separate `/tara-maintenance` actual analysis from
  `/tara-maintenance-example` synthetic evaluation.
- Simplify CPE `matched_by` evidence to `affected_cpes`.
- Constrain model summaries to compact, row-verifiable evidence tables.
- Migrate shared BBW inputs to the per-system architecture and reference-TARA
  paths introduced by PR #9, with labels updated for the current TARA.
- Replace flattened NVD applicability extraction with source-indexed
  configurations and a configuration-specific evaluation/report path while
  preserving legacy behavior and ordering.
- Compact oversized Pi tool results without dropping recommendation identifiers
  or decisions; complete detailed evidence remains in the JSON report.
- Revalidate `cve_update` before baseline dispatch and preserve the ordered
  Rejected/UNKNOWN/conflict/on-target decision precedence without changing
  inputs that do not carry update evidence.
- Reject identical resolved report/overlay paths and install each overlay via a
  same-directory temporary file plus `os.replace`; the two-output command remains
  non-atomic as a pair.
- Evaluation dataset builders now refuse to overwrite frozen datasets or
  annotation packs containing non-generated files; completed labels live under
  `labels/`, outside the blind pack.

### Fixed

- Enrichment loaders now validate calendar dates, handle UTF-8 BOM in gzip
  EPSS files, reject partial relationship inputs, and verify KEV completeness
  and dataset hashes.
- KEV additions no longer override a rejection transition; `rationale_class`
  distinguishes new CVEs, on-target content updates, legacy conflicts, and
  component unknowns.
- Missing individual technique edges now increment `unresolved_edges`; the
  CAPEC table and ATT&CK bundle differences are reported as `bundle_only` and
  `table_only`.
- Explicit DeepSeek provider selection avoids ambiguous model resolution.
- In-flight-only Pi invocation guards prevent concurrent duplicates while
  allowing completed calls and failure retries.
- Regression gates detect corrected CVE IDs, incomplete CPEs, false CPE
  matching claims, and unsupported truncation statements.
- Range-only vulnerability inputs are now evaluated without requiring a
  duplicate `affected_cpes` entry.
- Unknown applicability now blocks version-exclusion `no_review` decisions.
- NVD records without CPE configurations become explicitly unresolved, and
  malformed NVD entries raise controlled input errors.
- Explicit unknown flags now block exclusion-based negative decisions, and the
  evidence metric recognizes unresolved-source evidence.
- External evaluation inputs reject duplicate IDs; Pi response validation
  accepts unresolved CPEs and sentence punctuation.
- Reports and TARA overlays reject overwriting any input artifact; Pi capability
  text now describes wildcard and numeric-range matching.
- Pi report outputs reject absolute and relative paths outside `maintenance/`.
- Malformed nested TARA fields now raise controlled input errors, and existing
  CVE suppression applies only to references targeting the matched component.
- Versioned configs reject unknown keys; null evaluation paths and configured
  `output_path: "-"` follow the documented CLI diagnostics and stdout contract.
- Canonical Pi path aliases share in-flight guards, truncated-report temporary
  directories are removed on shutdown, and provider credentials are not
  forwarded to the deterministic Python subprocess.
- Cross-component CVE rationales now match their retained evidence, and
  CPE-only matches retain component-level existing-reference suppression.
- Windows home variables remain available for `~` expansion, and same-batch
  duplicate tool errors include explicit wait-for-result guidance.
- Pi smoke validation reports malformed recommendations instead of raising
  uncaught key or type errors.
- Explicit provider/model environment values now override the local `.env`
  instead of being overwritten by `scripts/pi.sh`.
- Deterministic compatibility-view sorting now handles mixed integer, string,
  and null descriptive versions without cross-type comparison failures.
- Configuration evidence metrics require on-target existing references and
  actual negative configurations; full wildcard/N-A CPE parts follow NIST IR
  7695 as unsupported identities rather than malformed CPEs.
- Compacted Pi results now direct the agent to answer from the completed result
  instead of rerunning identical inputs solely to inspect omitted evidence; the
  NVD example prompt also rejects abbreviated or partial CPE strings.
- Update fixtures now include applicable configurations and `published`
  metadata, and every `final_decision` is exercised through the public evaluator.
  Strict JSON handling rejects non-finite numbers in diff, normalized update, and
  maintenance output paths.
- New overlay files honor the process umask and replacement preserves an existing
  target's mode; baseline/evaluation share one update decision/rationale
  implementation.
- Protocol scoring rejects missing, duplicate, and unknown predictions, reports
  extras explicitly, measures evidence support over all predicted review cases,
  and excludes abstentions from true negatives and the FPR denominator.
- External evaluation documents with missing/null changes and contradictory
  NOT_APPLICABLE/no-review evidence with existing references are rejected.
- The tracked NVD evaluation output is regenerated with eight correct decisions
  and one unresolved N/A-version case.
- Audit seals, agreements, and manifests use relocatable dataset-relative paths;
  reference decisions and regression-change documents receive strict validation.
- Dataset derivation retains the sealed historical range semantics and schema,
  while original/derived hashes remain manifest-locked.
- Annotation migration preserves model metadata and row identity; malformed
  reference/mapping/external-change containers now produce controlled errors.
- Seal inputs are contained within their dataset, and blind packs also remove
  nested NVD identifiers and re-identifying timestamps.
- Blind packs remove CISA/KEV scenario hints, and Git dirty-state provenance is
  sampled before staging directories exist.
- Sealing requires exact reference/annotation coverage and hash-frozen changes;
  pack instructions distinguish single- and dual-annotation workflows.
