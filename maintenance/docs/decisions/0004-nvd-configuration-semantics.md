# 0004: NVD configuration semantics and inventory-aware applicability

Status: Accepted

This ADR partially supersedes [ADR 0003](0003-nvd-version-aware-applicability.md)
for configuration applicability; its offline-snapshot and numeric-range decisions
remain in effect.

## The problem

NVD CVE API 2.0 configurations are Boolean applicability expressions, not flat
lists of vulnerable CPEs. Flattening configurations can create false matches by
discarding node/configuration operators, negation, and platform prerequisites.
It also loses the source identity and evidence needed to explain unresolved or
negative decisions.

The architecture inventory may be incomplete. Treating every absent product as
proof of non-applicability would create false negative decisions.

## Options considered

- **Selected option: preserve configurations and evaluate them deterministically
  with three-valued logic and explicit inventory assumptions.**
- Continue flattened matching and require analysts to reconstruct platform
  prerequisites manually.
- Send raw configurations to an LLM without a deterministic applicability
  evaluator.
- Treat the current shared architecture as a closed inventory.

## Decision

The NVD adapter preserves `configurations`, `nodes`, and every `cpeMatch`,
including `vulnerable: false`, operators, negation, ranges, source indices, and
`matchCriteriaId`. A normalized change containing `configurations` uses only the
configuration evaluator; legacy flat inputs retain the previous matcher and
report behavior. Node `children` is rejected under pinned NVD schema 2.2.4
rather than assigned invented semantics.

Rule, node, and configuration evaluation uses Kleene `TRUE`/`FALSE`/`UNKNOWN`.
The existing numeric/dotted range rules are retained. Unsupported identities,
attributes, and versions remain unresolved unless a supported conjunct is
definitively false. CPE binding distinguishes legal escaped literals from
wildcards and rejects invalid escapes such as `\-`.

Open inventory is the default. Closed inventory requires an explicit item-level
completeness and alias-resolution declaration, concrete identities, and strict
container validation. Invalid closed declarations are input errors, never an
implicit fallback to open mode.

Affirmative vulnerable and platform witnesses are tracked separately from truth
values. Negation clears witnesses. Applicability requires a positive vulnerable
witness in the same true configuration. Platform-only negative decisions require
all vulnerable rules in that configuration to be false; unknown or disqualified
vulnerable evidence cannot be hidden by a true platform alternative.

Reports retain schema version 1.0 and existing compatibility fields while adding
nested configuration evidence, inventory mode, aggregate applicability,
provenance, deterministic rule reasons, disqualified evidence, and stable
sorting/deduplication. Manifest-driven NVD conversion verifies raw snapshot
hashes and preserves API provenance. Conversion and report recommendation order
follow input order.

## Consequences

- Deterministic evaluation requires no network access or exponential path
  enumeration.
- `NOT_APPLICABLE` is limited to the supplied architecture, inventory
  declaration, and snapshot; it is not proof that the vehicle is permanently
  unaffected.
- Existing TARA references are not silently suppressed when negative
  applicability evidence conflicts with them.
- Unsupported full CPE 2.3 attributes, alias inference, online CPE Dictionary
  lookup, and official-schema validation remain outside this iteration.
- Multi-output report/TARA writes remain non-atomic as a separate engineering
  roadmap item.
- The authoritative behavior and 28 acceptance tests are defined in
  `../specs/nvd-configuration-semantics.md`.

## Validation

Validation uses consumer-visible synthetic configuration fixtures, legacy
regressions, the eight tracked offline NVD snapshots, Python and Node suites,
and the synthetic and NVD experiment scenarios. Final observed results are
recorded in `../ITERATION_LOG.md`; this decision alone is not a test-pass claim.

NVD data requires the notice: "This product uses data from the NVD API but is
not endorsed or certified by the NVD."
