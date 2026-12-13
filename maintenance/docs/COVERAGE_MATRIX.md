# Maintenance scenario coverage

This matrix distinguishes implemented behavior from planned roadmap items. Real
CVE labels refer to the tracked NVD snapshots and the reference BBW
architecture. Synthetic cases provide controlled boundaries that the selected
real records do not cover.

| Scenario | Data | Expected behavior | Status |
| --- | --- | --- | --- |
| New CVE, exact CPE | CVE-2020-22284 | Match COMP-EBCM; review | Covered |
| New CVE, inclusive range | CVE-2021-34434 | Match Mosquitto 2.0.10; review | Covered |
| New CVE, applicable range | CVE-2022-0847 | Match kernel 5.10.70; review | Covered |
| New CVE, version exclusion | CVE-2020-12351 | Kernel 5.10.70 excluded; no review | Covered |
| New CVE, unaffected older range | CVE-2014-4883 | lwIP 2.1.2 excluded; no review | Covered |
| New CVE, N/A/git-head CPE | CVE-2020-22283 | Do not interpret `-` as all versions; applicability stays unknown and the decision is `unresolved` | Covered |
| Existing CVE, version conflict | Synthetic TARA | Review TARA/NVD conflict | Covered |
| New CVE with feature-specific description | CVE-2024-3935 | Version match triggers review, not exploit confirmation | Covered |
| Additional real configuration record | CVE-2024-10525 | Exercise client/callback precondition and range | Covered |
| Unknown component/product | Synthetic | Unresolved | Covered |
| Range supplied without duplicate CPE list | Audit fixture | Evaluate range and match component | Covered |
| Unknown component plus excluded known version | Audit fixture | Unresolved, never no_review | Covered |
| NVD record without CPE configurations | Awaiting-analysis fixture | Explicit applicability unknown; unresolved | Covered |
| Malformed NVD vulnerability entry | Invalid fixture | InputError instead of attribute exception | Covered |
| Explicit unknown flag plus version exclusion | Audit fixture | Unresolved, never no_review | Covered |
| External evaluation data with duplicate IDs | Evaluation fixture | Reject before indexing | Covered |
| Unresolved CPE cited with punctuation | Pi response fixture | Accepted as valid source evidence | Covered |
| Report/TARA output targeting any input | CLI fixtures | Reject without modifying input | Covered |
| Nonnumeric version comparison | Synthetic | Unresolved, never guessed | Covered |
| All range boundaries | Synthetic | Inclusive/exclusive comparisons | Covered |
| Same nested component state | Synthetic | No review | Covered |
| Effective component state change | Synthetic | Review with changed fields | Covered |
| Added/removed null field | Synthetic | Detected as a real diff | Covered |
| Invalid JSON/config/CVE | Synthetic | Input error, no partial report | Covered |
| Repeated identical Pi call | Agent event stream | Block duplicate execution | Covered |
| Wrong agent input substitution | Agent event stream | Fail experiment | Covered |
| Incomplete/misattributed CPE summary | Agent event stream | Fail experiment | Covered |
| TARA output preserves original content | Real BBW round-trip comparison | Original JSON unchanged outside review overlay | Covered |
| Configuration/node AND/OR/negation applicability | Spec fixtures + real NVD regression | Full three-valued evaluation | Covered |
| Vulnerable product with missing AND platform | Open versus validated closed inventory | Open unresolved; closed evidence-based no review | Covered |
| TRUE platform OR UNKNOWN vulnerable rule | Adversarial configuration fixture | Unknown/unresolved, never negative suppression | Covered |
| Invalid closed inventory containers/identities | Non-object, wildcard, partial-wildcard, N/A fixtures | InputError, never silent inventory skipping | Covered |
| Escaped literals and unsupported CPE attributes | Binding fixtures including invalid `\-` | Deterministic UNKNOWN/malformed reasons, no guessed match | Covered |
| Mixed UNKNOWN reasons and evidence ordering | Multi-entry, duplicate-criteria fixtures | Sorted reason selection and byte-identical reports | Covered |
| Manifest provenance and multi-input conversion | Eight raw snapshots plus order/error fixtures | Raw hash verification and argument-order output | Covered |
| Legacy update-attribute divergence | `update=rc1`, installed 5.9.0 | Configuration UNKNOWN; legacy behavior unchanged | Covered |
| Existing CVE status update | Synthetic snapshot pairs | Policy-based review; Rejected references require reconciliation | Covered |
| Existing CVE description/CVSS update | Synthetic pair plus unit tests covering CVSS v2/v3.0/v3.1/v4.0 | Ordered before/after evidence and policy-based review | Covered |
| Existing CVE CISA update | Synthetic addition pair; removal/partial-field unit tests | Complete four-field evidence; removal is not proof of no exploitation | Covered |
| Existing CVE configuration update | Source/equivalence-view fixtures | Content comparison preserves evidence and current applicability controls decisions | Covered |
| Update evidence and output safety | Closed-validator, manifest, write-failure, overlay, and Pi fixtures | Strict rejection, deterministic reports, complete overlay evidence, compact model views | Covered |
| KEV listing present, no transition | Synthetic snapshot pair | Annotation only, decision unchanged | Covered |
| KEV absent -> present, applicable with on-target reference | Synthetic snapshot pair | `review_required`, class `kev_added` | Covered |
| KEV transition on NOT_APPLICABLE or UNKNOWN | Synthetic snapshot pair | No decision change, evidence retained | Covered |
| KEV present -> absent | Synthetic snapshot pair | Annotation only, previous-row fields | Covered |
| EPSS ordering | Real EPSS snapshot | `priority_order` changes, decisions do not | Covered |
| CWE -> CAPEC -> ATT&CK path | Real CWE, CAPEC, ATT&CK catalogues | 24 paths across the eight records | Covered |
| Unresolved mapping hop | Real catalogues | Counted in `unresolved_edges`, never guessed | Covered |
| Relationship context changes a decision | Ablation, shadow counterfactual | No change; shadow reports 2 would-change cases | Covered |
| Ablation isolates relationship context | A/B/B+/C configurations | B and B+ have 0 relationship paths; C has 24 | Covered |
| KEV manifest completeness and synthetic previous | KEV manifests | Complete current accepted; documented synthetic previous accepted; undeclared filtered snapshots rejected | Covered |
| Dataset and artifact hash verification | Dataset manifest | Raw and derived-table hashes verified; mismatch rejected | Covered |
| NVD CISA/KEV disagreement | Synthetic mismatch | Both retained; `kev.cisa_disagreement` reports fields | Covered |
| Enrichment absent | No enrichment inputs | Byte-identical baseline report | Covered |
| OpenCTI relationship adapter | Not applicable | Offline KEV/EPSS/ATT&CK route selected; reconsider only through a new ADR and specification | Out of scope (ADR 0006) |
