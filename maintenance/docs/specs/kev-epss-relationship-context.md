# KEV, EPSS, and relationship-context enrichment specification

Status: Draft (v0.2, revised after internal review)

Date: 2026-12-06
Last revised: 2026-12-06

## 1. Purpose

This specification defines how the maintenance subproject consumes additional
public evidence as an **annotation layer plus one explicit transition trigger**:

- CISA Known Exploited Vulnerabilities (KEV),
- FIRST EPSS scores,
- ATT&CK technique context reached through `CVE -> CWE -> CAPEC -> ATT&CK`.

Three classes of evidence are consumed through five artifacts: the KEV
catalogue, the EPSS score file, the ATT&CK STIX bundle, the CWE catalogue, and
the CAPEC catalogue.

It also defines a falsifiable experiment that measures whether this evidence
changes a maintenance decision. The measured answer may be "no", and this
specification requires that outcome to be reported rather than assumed away.

The result is review evidence and a separate priority view. It is not an
ISO/SAE 21434 risk calculation, an automatic TARA rewrite, or proof that an
attack against this item is feasible.

OpenCTI is out of scope; Section 5.2 records why.

## 2. Normative language

The words MUST, MUST NOT, REQUIRED, SHOULD, MAY, and OPTIONAL are interpreted
according to RFC 2119. `UNKNOWN` remains an applicability result, not an
exception. `InputError` denotes malformed or inconsistent input, not
valid-but-incomplete evidence. Applicability values `APPLICABLE`,
`NOT_APPLICABLE`, and `UNKNOWN` are those of the existing configuration
specification.

## 3. Normative sources

- [CISA KEV catalogue CSV](https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv),
  header verified 2026-12-06:
  `cveID,vendorProject,product,vulnerabilityName,dateAdded,shortDescription,requiredAction,dueDate,knownRansomwareCampaignUse,forensicTriage,notes,cwes`.
- [FIRST EPSS](https://www.first.org/epss/) daily score archive, consumed
  offline from a frozen `.csv.gz`.
- [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data),
  enterprise bundle, consumed from a versioned release path rather than a
  `latest` URL.
- [CWE catalogue](https://cwe.mitre.org/data/downloads/cwec_latest.xml.zip),
  `Related_Attack_Patterns`.
- [CAPEC catalogue](https://capec.mitre.org/data/xml/capec_latest.xml),
  `Taxonomy_Mappings`.
- [NVD configuration semantics](nvd-configuration-semantics.md) and
  [NVD existing-CVE update detection](nvd-update-detection.md) for the existing
  decision contract, precedence, and monitored fields.
- ADR 0003, ADR 0004, ADR 0005 for offline snapshots and deterministic
  applicability. This specification requires a new ADR 0006 before
  implementation.

KEV, EPSS, ATT&CK, CWE, and CAPEC are public data requiring no API key. NVD
notice: this product uses data from the NVD API but is not endorsed or certified
by the NVD.

## 4. Terminology

- **Enrichment snapshot**: an immutable copy of one artifact, recorded with
  `artifact`, `retrieved_at`, `sha256`, and, where the artifact carries one, a
  version or score date.
- **KEV listing**: the KEV row for one CVE in one snapshot, if any.
- **Transition**: the difference in listing state for one CVE between an
  explicit previous snapshot and a current snapshot.
- **Relationship path**: a chain `CWE -> CAPEC -> ATT&CK technique` in which
  every hop resolves against a versioned mapping table.
- **Annotation**: evidence attached to a recommendation without changing its
  decision.
- **Trigger**: an input transition that changes a decision.
- **Rationale class**: a machine-readable value naming which rule produced a
  decision, independent of the free-text rationale.

## 5. Scope

### 5.1 In scope

- KEV as a per-CVE annotation, and one trigger: the `absent -> present`
  transition, subject to Section 7.2.
- EPSS as a per-CVE annotation used only for the priority view.
- Offline ATT&CK parsing and two versioned mapping tables, used to attach
  technique context.
- A four-configuration ablation with a shadow counterfactual.
- Additive extension of the normalized change with `weaknesses` (Section 6.4).

### 5.2 Out of scope: OpenCTI

The roadmap lists an optional OpenCTI adapter "after a test instance is
available". The published per-component minimums are approximately OpenCTI core
8 GB, Elasticsearch or OpenSearch 8 GB, Redis 1 GB, RabbitMQ 512 MB, plus
object storage, several workers, and connectors; the documented installation
starts five or more services and expects a kernel `vm.max_map_count` setting
([deployment overview](https://docs.opencti.io/latest/deployment/overview/),
[installation](https://docs.opencti.io/latest/deployment/installation/),
retrieved 2026-12-06). That is not sustainable for this subproject, and the
value of relationship data is an untested hypothesis.

The same technique context is obtainable offline from the public STIX bundle
and mapping tables. If an instance becomes available, a GraphQL adapter can be
added behind the same decision contract, with its own specification and ADR
covering the additional relationship types it introduces.

### 5.3 Out of scope: automatic risk

No rule in this specification MAY rewrite a TARA, change a risk rating, or
infer ISO/SAE 21434 impact from CVSS, EPSS, KEV, ATT&CK, CWE, or CAPEC.
Technique context is generic adversary-behaviour taxonomy, not evidence of
exploitation against this item.

## 6. Data contracts

### 6.1 KEV snapshots

- A current snapshot MUST be a complete official catalogue export and MUST have
  a sibling manifest declaring `complete: true`. An undeclared filtered current
  snapshot is an `InputError`.
- A previous snapshot MAY be a documented synthetic reconstruction when its
  manifest declares `synthetic: true`, `derived_from`, and `rule`. CISA does not
  publish historical catalogues, so this is the only reproducible way to
  construct an `absent -> present` transition; an undeclared filtered subset is
  still an `InputError`.
- The loader MUST parse with a CSV reader that handles UTF-8 BOM, CRLF, quoted
  fields containing commas and newlines. Hand-written splitting is prohibited.
- Columns MUST be mapped by header name. Unknown columns MUST be ignored.
- REQUIRED columns: `cveID`, `dateAdded`, `dueDate`,
  `knownRansomwareCampaignUse`. `cwes` is OPTIONAL.
- `cveID` MUST be trimmed, upper-cased, and match `CVE-\d{4}-\d{4,}`.
  Duplicate `cveID` values are an `InputError`.
- `dateAdded` and `dueDate` MUST be `YYYY-MM-DD`.
- `knownRansomwareCampaignUse` MUST be one of `Known` or `Unknown` after
  trimming; any other value is an `InputError`.
- An empty `cwes` cell is valid. Non-empty `cwes` MUST split on `,` or `;`, and
  each token MUST match `CWE-\d+`.
- A snapshot pair MUST be validated: both manifests present, same required
  columns, `current.retrieved_at >= previous.retrieved_at`. A reversed pair is
  an `InputError`. Identical hashes are valid and yield no transition.
- A dataset `manifest.json` MUST be usable to verify every supplied artifact's
  raw SHA-256; a mismatch is an `InputError`.

### 6.2 EPSS snapshots

- The archive is `.csv.gz`. The `sha256` MUST cover the raw gzip bytes.
- The file begins with a `#model_version:...,score_date:...` comment line; the
  loader MUST skip it and MUST record both values.
- Columns `cve`, `epss`, `percentile`. `epss` and `percentile` MUST parse as
  finite decimals in `[0, 1]`; scientific notation MUST be accepted; `NaN` and
  infinities are an `InputError`.
- Duplicate `cve` rows are an `InputError`.
- Evidence MUST carry `score_date` and `model_version` in addition to the
  snapshot hash.

### 6.3 ATT&CK bundle

- Only objects with `type == "attack-pattern"` are indexed.
- Only external references with `source_name == "mitre-attack"` are used;
  `S####` and `G####` identifiers MUST NOT be indexed.
- Duplicate technique identifiers are an `InputError`.
- Objects marked `revoked` or `x_mitre_deprecated` MUST be excluded and counted.
- The bundle version (`x_mitre_version` of the collection) and the bundle hash
  MUST be recorded; a bundle without the collection version is an `InputError`.
- Live `capec` external references are used when present; otherwise the derived
  `capec -> attack` table supplies the final hop. The symmetric difference is
  reported as `bundle_only` and `table_only`.

### 6.4 CWE and CAPEC mapping tables

- The `cwe -> capec` table is derived from CWE
  `Related_Attack_Patterns/Related_Attack_Pattern/@CAPEC_ID`.
- The `capec -> attack` table is derived from CAPEC
  `Taxonomy_Mappings/Taxonomy_Mapping`, filtered to the ATT&CK taxonomy.
- Each table MUST record the source artifact, source version, raw-artifact hash,
  derived-table hash, generation command, and `retrieved_at`.
- The current CWE catalogue's `Related_Attack_Pattern` entries carry only
  `CAPEC_ID`; the derived table records an optional `Nature` attribute when a
  source provides one and reports `unspecified` otherwise. The ablation reports
  the resulting `counts.natures`.
- Where a live ATT&CK bundle mapping exists it is authoritative for the final
  hop; otherwise the derived `capec -> attack` table is used. The symmetric
  difference is reported as `bundle_only` and `table_only`, not silently
  resolved.

### 6.5 CVE to CWE

- The normalized change MUST gain an additive `weaknesses` field derived from
  the NVD `weaknesses` array: the entries' `description` values, tagged with
  `Primary` or `Secondary`, with `NVD-CWE-*` placeholder identifiers filtered
  out, de-duplicated, and sorted.
- `weaknesses` MUST NOT be added to the update-detection monitored fields
  without a revision of `nvd-update-detection.md`.
- Where KEV also lists `cwes`, the union MAY be used for relationship context,
  and provenance MUST be recorded per source.

### 6.6 Data placement and licensing

- Enrichment data MUST live under `experiments/datasets/enrichment/` with a
  `manifest.json` recording artifact, source URL, `retrieved_at`, `sha256`,
  version or score date, and the command that produced the file.
- The KEV CSV and the two derived mapping tables SHOULD be tracked. The EPSS
  archive and the ATT&CK bundle MUST be regenerated by a fetch script and
  verified by hash, unless the repository adopts Git LFS.
- `experiments/README.md` MUST record attribution and license terms for CISA,
  FIRST, MITRE, and the CWE/CAPEC catalogues.
- Every experiment MUST record the commit or tag, the previous/current KEV pair,
  the EPSS `score_date`, and the ATT&CK, CWE, and CAPEC versions.

## 7. Decision policy

### 7.1 Presence is annotation; transition is a trigger

- A KEV listing in the current snapshot is an **annotation** and MUST NOT change
  a decision.
- Only the `absent -> present` **transition** between an explicit previous and
  current snapshot pair is a trigger, and only under Section 7.2.
- EPSS and relationship paths are annotations only.

### 7.2 KEV transition interaction

| Current applicability and reference state | Effect of `absent -> present` |
| --- | --- |
| `APPLICABLE` with an on-target TARA reference | `review_required`, rationale class `kev_added` |
| `APPLICABLE` without an on-target reference | Existing new-CVE rule already yields `review_required`; KEV annotates and raises priority, and the decision and its rationale class stay unchanged |
| `NOT_APPLICABLE`, any reference state | No decision change; annotation only |
| `UNKNOWN` | No decision change; `unresolved` is preserved, KEV evidence retained |
| Rejection transition | No decision change; the existing rejection row wins, KEV evidence retained |

Section 7.2 is the only place where enrichment can change a decision. Any change
to this table MUST be accompanied by a revision of the configuration
specification's decision mapping and of the evaluation evidence metric.

### 7.3 Precedence and rationale class

Precedence is extended, not replaced:

1. Rejected reference or unknown applicability (existing).
2. Negative-applicability conflict (existing).
3. `kev_added` (this specification, Section 7.2).
4. Applicable content update (existing, ADR 0005).
5. Applicable and otherwise untriggered: `review_required` by existing rules.
6. Otherwise: `no_review`.

Precedence selects the reported rationale class and MUST NOT override rows 1
and 2, which are safety guards.

Reports produced with enrichment inputs MUST carry a machine-readable
`rationale_class` in
`{kev_added, rejected_reference, unknown_applicability, negative_conflict,
content_update, new_cve, existing_reference, negative_applicability,
component_change, component_unknown, component_unchanged}`. The free-text
rationale remains an explanation and MUST NOT be used for comparison. Reports
without enrichment inputs remain byte-identical and do not add the field
(Section 10).

## 8. Evidence contract

Enrichment evidence MUST live under a single `evidence.enrichment` namespace.

```jsonc
"evidence": {
  "enrichment": {
    "sources": {
      "kev_previous": {"artifact": "kev", "sha256": "...", "retrieved_at": "..."},
      "kev_current":  {"artifact": "kev", "sha256": "...", "retrieved_at": "..."},
      "epss":         {"artifact": "epss", "sha256": "...", "score_date": "...", "model_version": "..."},
      "attack":       {"artifact": "attack-stix", "sha256": "...", "version": "..."},
      "cwe_capec":    {"artifact": "cwe", "sha256": "...", "table_sha256": "..."},
      "capec_attack": {"artifact": "capec", "sha256": "...", "table_sha256": "..."}
    },
    "kev": {
      "status": "added | present | removed",
      "date_added": "2026-11-30",
      "due_date": "2026-12-21",
      "ransomware_use": "Known",
      "cwes": ["CWE-306"]
    },
    "epss": {"score": 0.42, "percentile": 0.97},
    "relationship": {
      "cwe_sources": {"nvd": ["CWE-306"], "kev": ["CWE-306"]},
      "paths": [{"cwe": "CWE-306", "capec": "CAPEC-115", "attack": ["T1078"]}],
      "counts": {
        "cwes": 1, "capecs": 1, "techniques": 1, "paths": 1,
        "unresolved_edges": 0, "bundle_missing": 0, "bundle_only": 0,
        "table_only": 0, "natures": {"unspecified": 1},
        "cves_without_cwe": 0, "truncated_paths": 0
      }
    }
  }
}
```

- Where a source has a listing or score for the CVE, the corresponding block
  MUST be present. Where it does not, the block MUST be absent, never invented.
- For `status: "removed"`, `date_added`, `due_date`, and `cwes` MUST come from
  the previous row.
- `evidence.cisa` from the NVD record remains the NVD-sourced statement and
  MAY lag the KEV catalogue. Both MUST be retained; neither MAY silently
  overwrite the other. A disagreement MUST be reported as
  `kev.cisa_disagreement` with `nvd_cisa_present` and `differences`; a removal
  is reported as `kev_removed` and a missing NVD statement as
  `nvd_cisa_missing`.
- `paths` MUST be de-duplicated and sorted. `unresolved_edges` counts unique
  edges, not path multiplicity. `cves_without_cwe` is reported separately as a
  coverage gap.
- Paths MUST be capped; the cap and the number of truncated paths MUST be
  reported.

## 9. Priority view

The existing invariant that `recommendations` preserve input order MUST NOT
change. Instead:

- A report produced with enrichment inputs MUST gain `priority_order`: an
  ordered list of `change_id` values. A report without enrichment inputs remains
  byte-identical and does not add the field.
- The sort key, in order: KEV status `added` or `present` first; EPSS
  percentile descending with missing EPSS last; `review_required` before
  `unresolved` before `no_review`; `change_id` ascending in lexicographic order.
- KEV status `removed` and absent listings sort after `present`.
- The ordering MUST be deterministic for identical input.

## 10. Implementation interface

- Python: `load_kev_snapshot`, `load_epss_snapshot`, `load_attack_index`,
  `load_mapping_table`/`load_mapping_tables`, `enrich_recommendations` (the
  public name for `apply`), and an optional `enrichment` parameter on
  `evaluate_changes` and `evaluate_dataset`.
- CLI: `--kev-previous`, `--kev`, `--epss`, `--attack-bundle`, `--cwe-capec`,
  `--capec-attack`, `--enrichment-manifest`, `--enrichment-retrieved-at`, and
  `--kev-previous-retrieved-at`. Precedence follows the existing CLI-over-config
  rule.
- Configuration: `config.py` currently enforces a closed key set. It gains
  individual enrichment path keys plus `enrichment_manifest_path`,
  `enrichment_retrieved_at`, and `kev_previous_retrieved_at`; otherwise
  configuring enrichment raises `InputError`.
- Opt-in: with no enrichment input, the report MUST be byte-identical to the
  current behaviour. Mapping tables are REQUIRED only when relationship context
  is requested. `rationale_class` and `priority_order` are emitted only when
  enrichment inputs are supplied.
- KEV snapshots require sibling manifests in the CLI/`load_enrichment` path;
  `load_kev_snapshot` enforces the completeness or synthetic declaration when a
  manifest is supplied. The dataset manifest verifies raw hashes when supplied.
  `experiments/enrichment_fetch.py` regenerates raw artifacts and
  `experiments/build_enrichment_tables.py` regenerates the tables.
- Both the legacy change path and the NVD configuration path MUST support
  enrichment.
- The Pi tool schema and `evaluate_dataset` MUST pass the same enrichment
  inputs to `evaluate_changes`; `MaintenanceBaseline.evaluate` is the single
  enrichment boundary.
- `schema_version` MUST remain `"1.0"`; all changes are additive.

## 11. Ablation

Four configurations on the same eight real NVD records and the BBW reference
TARA:

| Configuration | Input |
| --- | --- |
| A | NVD snapshots, architecture, TARA (current behaviour) |
| B | A plus KEV and EPSS annotation and the priority view, **without** the Section 7.2 trigger |
| B+ | B plus the Section 7.2 trigger |
| C | B+ plus relationship annotation and a **shadow** relationship counterfactual that is computed but never applied |

Reported: decision changes between A and B (expected none), between B and B+
(the KEV trigger effect), and between B+ and C (expected none); the shadow
would-change count; rationale-class changes; `priority_order` changes; and
enrichment coverage metrics.

The shadow counterfactual is deliberately broad: every `no_review`
recommendation with at least one relationship path would become
`review_required`. It is computed for the report and is never applied. Coverage
reports relationship path counts for each configuration; B and B+ must carry
zero, and C carries the paths.

The hypothesis H0 is that C does not change any decision and that the shadow
counterfactual does not change any decision either. If H0 holds, the report MUST
state that relationship context did not change any decision **on this eight-record
data set**, MUST NOT present it as an improvement, and MUST state that eight
records cannot support a general claim.

Any decision that does change MUST be listed and reviewed by hand.

## 12. Acceptance tests

1. A current KEV snapshot without a complete manifest, or an undeclared filtered
   subset, is rejected; a documented synthetic previous snapshot is accepted.
2. A KEV pair with `current.retrieved_at` earlier than the previous is an
   `InputError`.
3. A reversed or equal-hash pair yields no transition.
4. KEV CSV with BOM, CRLF, quoted commas, and an empty `cwes` cell parses.
5. A missing REQUIRED KEV column is an `InputError`.
6. A duplicate `cveID` is an `InputError`; identifiers are trimmed and
   upper-cased first.
7. An invalid `dateAdded` format or an unknown `knownRansomwareCampaignUse`
   value is an `InputError`.
8. An unknown KEV column is ignored.
9. A listing present in both snapshots annotates and does not change a decision.
10. `absent -> present` on an `APPLICABLE` CVE with an on-target reference yields
    `review_required` with class `kev_added`.
11. `absent -> present` on `NOT_APPLICABLE`, `UNKNOWN`, or a rejection transition
    changes no decision and retains KEV evidence.
12. `present -> absent` yields `status: "removed"` with previous-row fields and
    no trigger.
13. EPSS comment line is skipped and `score_date` and `model_version` recorded.
14. EPSS values in scientific notation parse; `NaN`, infinity, and out-of-range
    values are an `InputError`.
15. A duplicate EPSS `cve` row is an `InputError`.
16. `weaknesses` are extracted from NVD, `NVD-CWE-*` filtered, de-duplicated, and
    sorted, with Primary/Secondary tags.
17. ATT&CK indexes only `attack-pattern` with `mitre-attack` references;
    `S####` and `G####` are excluded.
18. Revoked and deprecated ATT&CK objects are excluded and counted.
19. A duplicate technique identifier is an `InputError`.
20. A complete `CWE -> CAPEC -> ATT&CK` path is reported once, de-duplicated and
    sorted.
21. An unresolvable hop, including one individual technique missing from the
    bundle, increments `unresolved_edges` and is never guessed.
22. A CVE with no CWE increments `cves_without_cwe`.
23. A disagreement between the CAPEC table and the ATT&CK bundle is reported as
    `bundle_only` and `table_only`.
24. `evidence.cisa` and `evidence.kev` are both retained, and
    `kev.cisa_disagreement` reports the difference.
25. With no enrichment input the report is byte-identical to current behaviour.
26. `recommendations` order is unchanged; `priority_order` is present and
    deterministic.
27. With enrichment inputs, `rationale_class` is present and machine-readable
    for every recommendation, including `component_unknown`.
28. Configuration with enrichment paths does not raise `InputError`.
29. Pi compaction retains KEV status, EPSS score and percentile, path counts,
    unresolved edges, and the complete-report path.
30. Removing `maintenance_review` from an enriched overlay reconstructs the
    original TARA exactly.
31. A CVE with both a KEV addition and a content update reports `kev_added` and
    preserves the update evidence; a rejection transition still wins.
32. Loading the KEV CSV, EPSS archive, and ATT&CK bundle completes within 60
    seconds on a laptop-class machine.
33. The pipeline runs offline; no network call is attempted.
34. A KEV manifest hash or completeness mismatch is an `InputError`.
35. A dataset manifest hash mismatch is an `InputError`.
36. A missing EPSS score sorts after a present zero percentile.
37. A component change receives no `evidence.enrichment` block.
38. `counts.natures` reports `unspecified` when the CWE source has no `Nature`.

## 13. Milestones

| Milestone | Deliverable | Estimate |
| --- | --- | --- |
| M0 | `weaknesses` in the normalized change, with tests | 0.5 day |
| M1 | KEV loader, manifest, pair validation, annotation, Section 7.2 trigger, tests 1-12 | 2 days |
| M2 | EPSS loader and priority view, tests 13-15, 26, 36 | 1 day |
| M3 | ATT&CK index, mapping tables, path builder, tests 17-23 | 2-3 days |
| M4 | Ablation harness, shadow counterfactual, report, tests 25, 33 | 1.5 days |
| M5 | Config, CLI, Pi schema, compaction, overlay round-trip, ADR 0006, tests 27-31, 34-35, 37-38 | 2 days |
| M6 | README, `experiments/README.md`, CHANGELOG, COVERAGE_MATRIX, ITERATION_LOG, attribution | 1 day |

Total is 7-10 working days for two people. The earlier 5-6 day estimate omitted
data acquisition, manifests, licensing, the ADR, and the gates.

## 14. Implementation and documentation gates

Each milestone MUST satisfy:

1. Full Python and Node test suites pass.
2. Both offline Pi experiments pass.
3. `README.md`, `experiments/README.md`, `CHANGELOG.md`, `COVERAGE_MATRIX.md`,
   and `ITERATION_LOG.md` are updated when behaviour, commands, or coverage
   change.
4. Dataset regeneration commands and `git rev-parse HEAD` are recorded.
5. No network access is required at evaluation time.
6. Credentials, local configuration, generated reports, and model event streams
   stay out of Git.
7. A consumer-visible regression test accompanies every defect closed.

## 15. Risks and limitations

- ATT&CK has no direct CVE relationship. The `CWE -> CAPEC -> ATT&CK` chain is
  coarse: one CWE maps to several CAPEC patterns and one CAPEC to several
  techniques. Precision loss MUST be reported with the coverage metrics, not
  hidden.
- KEV is positive evidence only. Absence from KEV MUST NOT be read as absence of
  exploitation.
- CISA does not publish historical KEV snapshots, so an `absent -> present`
  transition can only be constructed from snapshots captured over time or from
  a documented synthetic previous snapshot. Synthetic pairs MUST be labelled as
  such.
- EPSS is a probability model with its own error and is used only for ordering.
- The enrichment path annotates changes that are already present; it does not
  discover a CVE that no snapshot supplies. That boundary MUST be stated in the
  README.
- Eight records cannot support a general claim about whether enrichment changes
  decisions.

- The current CWE XML exposes no `Nature` on `Related_Attack_Pattern`; the table
  therefore reports `unspecified` and must not imply a nature filter.
- The previous KEV snapshot is a documented synthetic reconstruction, not a
  captured historical catalogue.
- Raw-hash verification requires the dataset manifest; KEV completeness is
  enforced by the sibling manifest.
