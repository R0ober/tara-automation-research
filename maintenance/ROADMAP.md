# Maintenance roadmap

## Current direction

Audited against `main` at `6322149` (PR #44) on 2026-12-07. The maintenance
route is offline-first and deterministic:

1. Normalize frozen NVD snapshots without losing source provenance.
2. Evaluate component changes, vulnerability applicability, and explicit
   previous/current CVE snapshot pairs.
3. Optionally attach frozen KEV, EPSS, and `CWE -> CAPEC -> ATT&CK` context.
4. Produce review recommendations and an optional TARA overlay for human
   approval; never rewrite attack trees or risk ratings automatically.

The Python engine remains authoritative. Pi is an invocation and explanation
interface, not a second decision engine.

### OpenCTI decision

PR #40 and [ADR 0006](docs/decisions/0006-kev-epss-and-relationship-context.md)
replaced the previous OpenCTI platform route with opt-in, frozen offline
snapshots. OpenCTI deployment, GraphQL/STIX ingestion, OpenCTI credentials,
markings, general relationship graphs, and NVD/OpenCTI deduplication are **out
of scope**, not pending milestones.

The offline route is not a feature-equivalent OpenCTI replacement. It supplies
specific vulnerability and technique context without operating a threat-
intelligence platform. Reconsidering OpenCTI requires a new ADR and
specification, concrete relationship requirements that the offline sources do
not meet, and a reproducible evaluation against the current offline baseline.

## Delivered baseline

### Applicability and existing-CVE updates

- CPE part/vendor/product matching, wildcard versions, numeric/dotted version
  ranges, all four range boundaries, matched-rule evidence, and conservative
  handling of unsupported or nonnumeric comparisons.
- Official NVD configurations/nodes/cpeMatch structure, AND/OR/negation,
  three-valued evaluation, vulnerable/platform witnesses, and open/closed
  inventory modes.
- Existing-TARA conflict review and explicit previous/current NVD snapshot
  comparison for `lastModified`, status, CVSS, CISA fields, descriptions, and
  configurations, including before/after evidence.
- Deterministic reports and reviewed-TARA overlays that preserve the original
  artifact. Removing `maintenance_review` reconstructs the input TARA.

Nonnumeric versions, product aliases, full CPE 2.3 attribute matching, and
automatic NVD history discovery remain open; they are not part of the delivered
claims above.

### Offline enrichment

- KEV and EPSS loaders with frozen-snapshot manifests and artifact hashes.
- `CWE -> CAPEC -> ATT&CK` paths from versioned mapping tables and an ATT&CK
  STIX bundle; unresolved hops are counted rather than guessed.
- Enrichment is annotation by default. The only enrichment decision trigger is
  a KEV `absent -> present` transition on an applicable CVE with an on-target
  TARA reference. EPSS affects only `priority_order`.
- Without enrichment inputs, the baseline report is unchanged. Enrichment only
  annotates CVEs already present in the change set; it does not discover new
  CVEs.

The recorded eight-record ablation found no decision change from relationship
context. Its shadow counterfactual would have incorrectly reviewed two
version-excluded CVEs. This is evidence for the current rule on this dataset,
not proof that relationship context has no value in general.

### Execution and verification

- Standalone Python CLIs, configuration isolation, Pi/DeepSeek integration,
  and synthetic/real-data evaluation commands.
- A GPU-free Minerva job for the deterministic enriched reviewer (PR #44).
  The gitignored raw enrichment artifacts must be fetched before building a
  fresh container image.
- Reverified on 2026-12-13: 296 Python tests and 14 Node tests passed; the
  synthetic evaluation remained 12/12 with two `unresolved`, and the selected
  real NVD evaluation is 8/8 with 5 `review_required`, 2 `no_review`, and 1
  `unresolved`. The N/A-version record is unresolved by design (finding 0001).

The eight real records and twelve synthetic cases are regression data, not an
independent benchmark or evidence of broad real-world accuracy. The tracked
NVD update pairs are synthetic/derived, and the previous KEV snapshot is a
documented reconstruction rather than captured history.

## P0: Continuous maintenance coverage

The current fetcher requires explicit CVE IDs, update detection requires an
explicit snapshot pair, and enrichment cannot add missing CVEs. A run therefore
does not establish that all relevant new or modified vulnerabilities were seen.

- Add NVD API 2.0 incremental retrieval with `lastModStartDate` and
  `lastModEndDate`, sequential requests, configurable delays, and optional
  `NVD_API_KEY`.
- Persist every raw response, API timestamp, source URL, and SHA-256 hash.
  Make retrieval-window boundaries, pagination, overlap, and retry behavior
  deterministic and inspectable.
- Pair current records with explicit prior snapshots without silently
  inventing history. Keep the existing offline explicit-pair workflow.
- Validate retrieved documents against the official NVD JSON schema in a
  separate schema-test workflow.

Acceptance: frozen multi-page fixtures demonstrate discovery of new and
modified CVEs, correct previous/current pairing, stable ordering, and no
duplicate recommendations. Incomplete windows, schema failures, missing
history, and hash mismatches fail explicitly without partial output.

## P0: Independent evaluation and operational metrics

- Expand beyond the selected eight NVD records with stratified component,
  version, unknown-product, nested-configuration, malformed, and
  awaiting-analysis cases.
- Obtain independent analyst labels; do not derive expected labels solely from
  implementation rules. Add actual NVD history where available instead of
  relying only on synthetic/derived update pairs.
- Keep `unresolved` visible and add a strict operational metric where an
  unresolved required-review case counts as an error. Do not change the meaning
  of the existing recall metric silently.
- Repeat KEV/EPSS/relationship ablations on the expanded data. Use captured
  historical KEV snapshots when available and label reconstructions as
  synthetic.

Acceptance: publish per-case decisions, evidence support, unresolved counts,
strict errors, and label provenance. Report enrichment decision changes and
relationship-path coverage separately; aggregate accuracy alone cannot close
this item.

## P1: Applicability and update completeness

- Define conservative handling for nonnumeric versions, product aliases, and
  unsupported CPE 2.3 attributes. Unknown evidence must not become
  `no_review`.
- Add explicit update policies for currently unmonitored fields, including
  references, weaknesses, tags, `affected`, publication metadata,
  vendor/evaluator comments, source identifiers, and SSVC where relevant.
- Preserve the distinction between `no_monitored_change` and an unchanged full
  NVD record. Do not infer ISO/SAE 21434 risk changes from CVSS, EPSS, or KEV.

Acceptance: adversarial fixtures cover each newly supported comparison and
update field, preserve provenance and decision precedence, and demonstrate
behavior on independent real records before broad accuracy claims are made.

## P1: Output and reproducible operations

- Make report writes atomic and define transaction behavior when both a report
  and a TARA overlay are requested. A later failure must not leave a new report
  beside a stale overlay or expose a partial JSON document.
- Preserve existing input-overwrite protection, deterministic bytes, file
  permissions, and complete pre-output validation.
- Make fresh-clone enrichment/container setup reproducible: fetch and verify
  raw artifacts before the image build and fail clearly when they are absent.
- Record enriched Pi agent sessions and manually review their compacted
  outputs. The existing GPU-free Minerva job covers only the deterministic
  path.

Acceptance: injected failures at each write stage leave either the complete old
output set or the complete new output set; a clean-checkout setup follows one
documented fetch/check/build/run sequence; enriched agent results preserve all
recommendations and authoritative report paths.

## P2: Enrichment and attack-path research

- Evaluate whether KEV transitions and EPSS ordering improve analyst triage on
  independent data. Do not add decision triggers without a controlled ablation.
- Investigate existing attack-path impact and previously unidentified
  cross-component chains using explicit architecture and TARA evidence.
- Treat indirect `CWE -> CAPEC -> ATT&CK` paths as generic technique context,
  not proof of exploitation or feasibility. Report unresolved hops and the path
  cap alongside results.
- Keep deterministic applicability separate from LLM interpretation and
  require human approval for every actual TARA or risk-rating change.

Acceptance: publish datasets, baselines, counterfactuals, per-case changes, and
negative results. Relationship volume or a higher EPSS score alone is not an
acceptance criterion.

## Engineering gates for each iteration

1. Preserve raw source evidence, provenance, deterministic ordering, and
   conservative unknown handling.
2. Add consumer-visible regression tests before closing a discovered failure.
3. Run all Python and Node tests plus offline synthetic and NVD experiments.
4. Update `README.md`, `experiments/README.md`, and `CHANGELOG.md` when behavior
   or commands change.
5. Update `ROADMAP.md`, the relevant ADR/specification, and
   `docs/COVERAGE_MATRIX.md` in the same PR as any scope or architecture change.
6. Keep credentials, local configuration, generated reports, raw downloads
   intended to be fetched, and model event streams out of Git.
