# 0006: KEV, EPSS, and relationship context as an annotation layer

Status: Accepted

## The problem

The maintenance decision currently uses only NVD applicability data. Reviewers
asked whether exploited-in-the-wild status, exploitation probability, and
ATT&CK technique context should influence a maintenance decision, and the
roadmap listed an OpenCTI adapter once a test instance exists. Adding any of
them raises three questions: which source is authoritative, whether enrichment
may change a decision, and how to keep results reproducible.

## Options considered

- **Selected option: opt-in, frozen offline snapshots; annotation by default and
  exactly one transition trigger.**
- Deploy OpenCTI and query it over GraphQL.
- Let an LLM read threat-intelligence prose and decide whether a TARA needs
  review.
- Treat any KEV listing, EPSS score, or relationship path as a review trigger.

## Rationale

OpenCTI is a platform, not a data source: the documented per-component minimums
sum to roughly 20 GB of resident memory across five or more services, with
30-50 GB of disk. That is disproportionate for a subproject, and the value of
relationship data is unproven. The same evidence is obtainable offline from the
public KEV CSV, the EPSS archive, the ATT&CK STIX bundle, and the CWE and CAPEC
catalogues.

KEV presence alone is not a TARA change: an applicable CVE that the TARA already
covers does change urgency, not the artifact. Only the `absent -> present`
transition, on an applicable CVE with an on-target reference, indicates that the
existing feasibility or coverage judgment should be revisited. Every other
enrichment result is annotation.

ATT&CK has no direct CVE relationship, so technique context is reached through
`CWE -> CAPEC -> ATT&CK`. Both hops lose precision; unresolvable hops are
counted rather than guessed, and the ATT&CK bundle is authoritative for the
final hop.

EPSS is a probabilistic score with its own error and is used only to order the
report.

## Consequences

- `weaknesses` is added to the normalized change; the tracked NVD change set is
  regenerated.
- Reports gain `rationale_class` and `priority_order` only when enrichment
  inputs are supplied; without them the report is unchanged. Evidence separates
  raw artifact hashes from derived `table_sha256` values and reports NVD/KEV
  disagreement instead of overwriting either statement.
- The four-configuration ablation includes a shadow counterfactual so the
  question "does relationship context change a decision" can be answered with
  data. On the eight reference records it changes no decision, while the shadow
  would have produced two reviews for version-excluded CVEs; relationship
  context is therefore not a decision signal on this data.
- CISA does not publish historical KEV snapshots. The previous snapshot in the
  ablation is reconstructed by filtering the current catalogue on `dateAdded`,
  is declared `synthetic: true` in its manifest, and is labelled as such. The
  current snapshot must declare `complete: true`.
- The current CWE catalogue exposes no `Nature` on `Related_Attack_Pattern`; the
  table reports `unspecified` rather than inventing a nature filter.
- Enrichment annotates changes that a snapshot already supplies; it does not
  discover CVEs absent from the change set.
- OpenCTI remains out of scope; an adapter would need its own ADR covering the
  additional relationship types.
