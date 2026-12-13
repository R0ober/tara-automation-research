# NVD configuration semantics specification

Status: Implemented

Date: 2026-11-22
Last revised: 2026-12-01

## 1. Purpose

This specification defines how the maintenance subproject must interpret NVD
CVE API 2.0 applicability configurations. Its goal is to decide whether a
vulnerability applies to software in the reference item without discarding
configuration structure or treating missing evidence as a negative result.

The configuration-preserving evaluator and evidence contract are implemented as
described in [ADR 0004](../decisions/0004-nvd-configuration-semantics.md).

## 2. Normative language

The words MUST, MUST NOT, REQUIRED, SHOULD, MAY, and OPTIONAL are interpreted
according to RFC 2119. REQUIRED is synonymous with MUST. `UNKNOWN` is a
semantic result, not an exception.

## 3. Normative sources

- [NVD CVE API 2.0 JSON schema version 2.2.4](https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema),
  definitions `config`, `node`, and `cpe_match`, retrieved 2026-12-01.
- [NVD vulnerability detail-page documentation](https://nvd.nist.gov/vuln/vulnerability-detail-pages),
  section "Known Affected Software Configurations".
- [NIST IR 7695, Common Platform Enumeration: Naming Specification Version 2.3](https://csrc.nist.gov/pubs/ir/7695/final),
  Figure 6-3 for formatted-string binding syntax, including `part` and `logical`.
- [NVD API guidance](https://nvd.nist.gov/developers/start-here).
- ADR 0003 for the existing numeric CPE range rules.

NVD notice: this product uses data from the NVD API but is not endorsed or
certified by the NVD.

## 4. Official data shape

The current official schema defines:

```text
vulnerabilities[]
  cve
    configurations[]       configuration alternatives
      operator?            relation between nodes: AND | OR
      negate?              negation of the configuration result
      nodes[]
        operator           relation between cpeMatch entries: AND | OR
        negate?            negation of the node result
        cpeMatch[]
          vulnerable       whether matching CPE Names are vulnerable
          criteria         CPE 2.3 match string
          matchCriteriaId  stable identifier for the match rule
          versionStartIncluding?
          versionStartExcluding?
          versionEndIncluding?
          versionEndExcluding?
```

Schema 2.2.4 does NOT define `children` on `node`. Implementations MUST NOT
invent child-node semantics. A node containing `children` is an `InputError`,
not an ignorable applicability expression. Other unknown extension fields MAY
be preserved in raw evidence but MUST NOT affect applicability unless a future
specification defines them. A future schema with applicability-bearing children
requires a specification revision before ingestion.

`vulnerable: false` identifies a non-vulnerable/platform match in the NVD
applicability statement. It is NOT equivalent to `negate: true`.

## 5. Scope

In scope:

- Configuration-level and node-level AND, OR, and negation.
- Multiple configuration alternatives.
- Vulnerable products and non-vulnerable platform requirements.
- Exact CPEs, wildcard-version CPEs, and the four numeric version bounds.
- Open and closed architecture-inventory assumptions.
- Three-valued evaluation, deterministic evidence, and review-decision mapping.
- Offline schema-valid NVD snapshots.

Out of scope:

- CVSS-to-ISO/SAE-21434 risk conversion.
- Exploitability or attack-feasibility proof.
- Online CPE Dictionary lookups during deterministic evaluation.
- OpenCTI relationship reasoning.
- Automatic TARA attack-tree or risk-rating modification.

## 6. Required change-document contract

The NVD adapter MUST normalize the applicability expression into a top-level
`configurations` field on each vulnerability change. Normalized field names are
snake_case; implementations MUST NOT offer alternative normalized layouts.
Source array order MUST be preserved. Zero-based `config_index`, `node_index`,
and `cpe_index` values MUST identify source positions, including duplicate
rules.

```json
{
  "configurations": [
    {
      "config_index": 0,
      "operator": "AND",
      "negate": false,
      "nodes": [
        {
          "node_index": 0,
          "operator": "OR",
          "negate": false,
          "cpe_match": [
            {
              "cpe_index": 0,
              "vulnerable": true,
              "criteria": "cpe:2.3:a:eclipse:mosquitto:*:*:*:*:*:*:*:*",
              "match_criteria_id": "07853BAC-AF86-4FF4-B0DB-FC0B91EE1E28",
              "version_start_including": "2.0.0",
              "version_end_including": "2.0.11"
            }
          ]
        }
      ]
    }
  ]
}
```

`source_snapshot` is part of the normalized change contract. The adapter always
emits all four keys; without provenance every value is `null`:

```json
{
  "source_snapshot": {
    "snapshot_id": "nvd-bbw-selected-v2/CVE-2020-12351.json",
    "sha256": "a09129076ef3ba9c7f8aa4addcd91f3ebf9405162bc613c30e7ed5103676ab8f",
    "api_timestamp": "2026-11-22T09:54:08.673",
    "api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-12351"
  }
}
```

Hand-written configuration changes MAY omit the entire `source_snapshot` field,
which is equivalent to four null values. A present object MUST contain exactly
these keys; omitting one or more keys inside a present object is an `InputError`.
Each value MUST be a nonempty string or `null`, and a non-null `sha256` MUST be
exactly 64 hexadecimal characters. Uppercase and lowercase hex are accepted.

Absent `negate` values normalize to `false`. Range keys and an optional
configuration `operator` remain absent when absent in the source. The adapter
MUST NOT sort or deduplicate the normalized tree. Every index is REQUIRED,
MUST be a non-boolean, non-negative integer, and MUST equal its element's array
position. Indices therefore start at zero, are contiguous and unique within
their level, and a rule's `(config_index, node_index, cpe_index)` tuple is
unique. `match_criteria_id` is required evidence but is not a substitute for
source identity. It MUST use the 36-character hyphenated UUID syntax with
hexadecimal digits; uppercase and lowercase UUIDs are accepted.

The presence of `configurations`, including an empty array, selects the
configuration evaluator. Such a change MUST NOT also contain
`affected_components`, `affected_cpes`, `affected_cpe_ranges`, or
`applicability_unknown`; mixed representations are an `InputError`. The NVD
adapter MUST NOT emit those legacy applicability fields alongside a
`configurations` field. For a missing or empty NVD `configurations` array, the
adapter MUST emit `configurations: []`, which evaluates as `UNKNOWN`.

Legacy changes without a `configurations` key continue through the existing
flattened matcher. The evaluator MUST NOT run both paths or merge their
matches. The configuration path MUST NOT use an exact-CPE string short-circuit
because every rule needs independent evidence.

Schema 2.2.4 has no node `children` field. The adapter MUST reject `children`
with `InputError` and MUST NOT traverse it. Other unknown extension fields MUST
NOT affect evaluation. Raw source snapshots remain unchanged; normalization is
not a replacement for raw evidence.

## 7. Rule-level matching

### 7.1 Match results and supported CPEs

Each CPE rule evaluated against one architecture software entry returns:

- `TRUE`: product and version criteria match.
- `FALSE`: the product is known not to match, or its version is outside the rule.
- `UNKNOWN`: product identity or version cannot be compared safely.

The existing CPE product comparison and numeric/dotted range behavior MUST be
reused. All four range operators MUST retain their inclusive/exclusive meaning.
Trailing zero equivalence already provided by the matcher is preserved.

CPE 2.3 attributes have this normative order:

```text
part, vendor, product, version, update, edition, language,
sw_edition, target_sw, target_hw, other
```

Formatted-string parsing splits on unescaped colons while preserving valid
backslash escapes. Minimum syntax validation requires the exact `cpe:2.3:`
prefix, thirteen fields including `cpe` and `2.3`, eleven nonempty printable
ASCII attribute fields, no dangling or invalid escape, and conformance to the
CPE 2.3 formatted-string binding. A failure is `UNKNOWN` with reason
`malformed_cpe`. A syntactically valid CPE 2.2 URI or unsupported CPE construct
is `UNKNOWN` with reason `unsupported_cpe`, not `malformed_cpe` or `InputError`.

The binding parser MUST retain both logical values and whether wildcard/N-A
tokens were escaped. Unescaped `*` and `?` are wildcards; escaped `\*` and `\?`
are concrete literal characters. An unescaped single `-` field is N/A. Hyphens
inside a value are unreserved literal characters and MUST NOT be escaped;
`foo-bar` is valid, while `\-` is an invalid escape and produces `malformed_cpe`.
Exact comparison uses unbound logical values and literal/wildcard metadata,
never a raw substring search for `*`, `?`, or `-`. The same distinction applies
to identity, version, and unsupported attributes.

Under the CPE 2.3 ABNF, `part = "h" / "o" / "a" / logical`, and logical values
are `*` and `-`. A full wildcard or N/A part is syntactically valid but not a
concrete identity; it produces `UNKNOWN` with reason `unsupported_cpe`. A `?`,
partial-wildcard, escaped literal wildcard, or any other part is malformed and
produces `malformed_cpe`.
A concrete product identity requires a case-folded `a`, `o`, or `h` part and
literal vendor/product values. Wildcard, partial-wildcard, or N/A
vendor/product identities are unsupported and produce `unsupported_cpe`; they
MUST NOT match every inventory entry. Escaped wildcard characters in
vendor/product are literal and MAY form a concrete identity. Identity
validation precedes inventory-absence handling in both modes.

CPE attributes are conjunctive. The supported attributes are part, vendor,
product, and version. Every specific constraint in `update`, `edition`,
`language`, `sw_edition`, `target_sw`, `target_hw`, or `other` MUST appear as an
`{"attribute": <name>, "value": <source value>}` object in the rule's
`unsupported_attributes` array, ordered by the attribute list above. Only an
unescaped full `*` in these attributes imposes no additional constraint;
unescaped `-` is specific N/A and escaped wildcards are specific literals.

If supported product/version constraints are definitively `FALSE`, the rule
remains `FALSE` with reason `version_outside_rule`: an unknown additional
conjunct cannot make a known mismatch applicable. If supported constraints are
`TRUE` but a specific unsupported attribute remains, the result is `UNKNOWN`
with reason `unsupported_cpe`. If supported constraints are `UNKNOWN`, the
result is `UNKNOWN`. Unsupported attributes MUST NOT be silently ignored.

CPE 2.3 name matching is case-insensitive. The configuration path therefore
case-folds part/vendor/product and exact version equality. This intentionally
differs from the legacy matcher's case-sensitive version equality to avoid
case-variant false negatives; legacy behavior remains unchanged solely for
compatibility. Numeric range comparison is unaffected.

An exact non-wildcard, non-N/A rule version without ranges uses exact matching.
An installed wildcard or N/A version under an exact rule is `UNKNOWN` with
reason `unknown_version`. A rule version of `-` without ranges matches only
installed `-`; installed `*` or `?` is `UNKNOWN` with `unknown_version`, and a
known non-N/A installed version is `FALSE` with `version_outside_rule`. A full
`*` rule version without ranges matches a known installed version; installed
`*`, `?`, or `-` is `UNKNOWN` with `unknown_version`. Partial-wildcard rule
versions are `UNKNOWN` with `unsupported_version_constraint`.

A range rule MUST have a full `*` version. Combining an exact, N/A, or
partial-wildcard rule version with range bounds is `UNKNOWN` with reason
`unsupported_version_constraint`. Nonnumeric installed versions or bounds used
in a numeric range produce `UNKNOWN` with `nonnumeric_version`. Malformed
versions and otherwise ambiguous version comparisons produce `UNKNOWN` with
`unknown_version`.

The configuration path MUST apply these guards without changing the legacy
flattened path's behavior. A rule with `vulnerable: false` uses the same
product/version matcher as a vulnerable rule. The flag controls witness and
evidence interpretation, not rule matching.

### 7.2 Inventory modes and completeness declaration

The evaluator MUST support an explicit inventory mode:

- `open`: absence of a compatible product in the architecture produces
  `UNKNOWN`. This is the safe default for an incomplete item inventory.
- `closed`: absence produces `FALSE` only after the architecture has explicitly
  declared its software inventory complete for the whole evaluated item and
  product aliases resolved.

The declaration MUST use this architecture shape:

```json
{
  "item_definition": {
    "software_inventory": {
      "complete_for_item": true,
      "product_aliases_resolved": true
    }
  }
}
```

Both fields MUST be literal `true` for closed evaluation. Otherwise the closed
request is an `InputError`; the evaluator MUST NOT silently fall back to `open`.
In open mode the declaration block does not affect applicability and its
completeness values are not validated.

Closed-mode container validation is strict and MUST NOT reuse silent-skip
indexing. Every component MUST be an object. A present `os` value MUST be an
object; a present `hosted_software` value MUST be an array; and every hosted
entry MUST be an object. Non-object components or OS values, non-array
`hosted_software`, and non-object hosted entries are `InputError`s.

Every present in-scope OS or hosted-software object MUST then have a
syntactically valid CPE 2.3 string with a concrete product identity as defined
in §7.1. Missing, malformed, wildcard, partial-wildcard, or N/A identity makes
the closed declaration inconsistent and is an `InputError`.
`identifier_status`, `valid_as_of`, and use of the shared BBW example are not
completeness declarations.

This specification does not implement an alias-resolution algorithm. The
declaration records the analyst's assertion that aliases have already been
resolved. The reference BBW architecture MUST NOT be marked complete merely to
exercise closed-mode tests; tests MUST use explicit synthetic declarations.

### 7.3 Aggregation across inventory entries

Rule identity parsing and validation happen before inventory aggregation. A
malformed CPE, CPE 2.2 URI, or unsupported full-wildcard/N-A part or
wildcard/partial-wildcard/N-A vendor/product identity is `UNKNOWN` in both
modes, even when no compatible entry exists. Closed absence MUST NOT convert an
incomparable rule into `FALSE`.

For a rule with a concrete supported product identity, compatible entries are
those whose parsed part/vendor/product key equals the case-folded rule key. The
rule is aggregated across those entries as follows:

1. If any compatible entry is `TRUE`, the rule is `TRUE`. Every matching entry
   is retained as evidence; evaluation does not stop at the first match.
2. Otherwise, if any compatible entry is `UNKNOWN`, the rule is `UNKNOWN`.
3. Otherwise, if at least one compatible entry exists and all are `FALSE`, the
   rule is `FALSE` with version-exclusion evidence.
4. If no compatible entry exists, the result depends on what the item
   definition declares. `software_inventory.authoritative_parts` lists the CPE
   parts (`a`, `o`, `h`) whose inventory the artifact enumerates exhaustively.
   Absence of a rule whose part is declared authoritative is `FALSE`; absence in
   any other part is `UNKNOWN` under open inventory. A validated closed
   inventory declares every part authoritative and keeps its existing
   requirements. Without the field, no part is authoritative and every absence
   is `UNKNOWN`, which preserves the previous open-inventory behaviour.

   Completeness is therefore a property of the artifact, not of a global switch:
   the item definition states which categories it knows exhaustively, and the
   evaluator applies that statement per rule. The inventory mode only decides
   whether every part is authoritative and whether the closed validation runs.

The rule-level `reason` is deterministic. An intrinsic identity/version failure
uses its §7.1 reason before inventory evaluation. Open absence and validated
closed absence use `no_compatible_product`; an aggregate `TRUE` uses `matched`;
and an aggregate `FALSE` with compatible entries uses `version_outside_rule`.
For aggregate `UNKNOWN` with compatible entries, sort `inventory_results` by
component ID, software kind, and installed CPE, then select the reason of the
first `UNKNOWN` entry. Mixed unknown reasons therefore need no secondary
priority table and cannot depend on input object insertion order.

Thus a known match takes precedence over unknown matches on other installations
of the same product. Masked `UNKNOWN` and `FALSE` entry results remain visible
in rule evidence. Other products do not convert a same-product version exclusion
into `UNKNOWN`. Rules are never merged by criteria string or `matchCriteriaId`.

## 8. Three-valued operators

Evaluation uses Kleene three-valued logic.

### AND

| Inputs | Result |
| --- | --- |
| Any `FALSE` | `FALSE` |
| All `TRUE` | `TRUE` |
| Otherwise | `UNKNOWN` |

### OR

| Inputs | Result |
| --- | --- |
| Any `TRUE` | `TRUE` |
| All `FALSE` | `FALSE` |
| Otherwise | `UNKNOWN` |

### NOT

| Input | Result |
| --- | --- |
| `TRUE` | `FALSE` |
| `FALSE` | `TRUE` |
| `UNKNOWN` | `UNKNOWN` |

`negate` absent means `false`; an explicit `null` is not an absent value. The
same absent-versus-null rule applies to `operator`: explicit `null` is outside
`AND`/`OR` and is an `InputError`. Node `operator` is REQUIRED by the official
schema. Configuration `operator` is OPTIONAL; when multiple nodes are present
and no configuration operator is available, the configuration result MUST be
`UNKNOWN` unless another normative NVD source defines the relation. Its
`negate` flag still applies to that `UNKNOWN` result. A single-node
configuration does not require an operator.

## 9. Evaluation procedure and affirmative witnesses

For each configuration, in source order:

1. Evaluate every `cpeMatch` against the architecture inventory using §7.
2. Combine CPE results using the node operator.
3. Apply node negation, when present.
4. Combine node results using the configuration operator.
5. Apply configuration negation, when present.
6. Record the result and evidence for every configuration, node, rule, and
   compatible inventory entry for which a rule result was computed.

Configurations are alternatives; aggregate their results according to §10.
Evaluation MUST be bottom-up and MUST NOT require exponential path enumeration
or network access.

Truth values alone are insufficient to identify affected software. Each node
and configuration therefore also carries two **affirmative witness sets**:
`vulnerable` and `platform`.

- A `TRUE` vulnerable rule contributes its rule identity to `vulnerable`.
- A `TRUE` rule with `vulnerable: false` contributes its identity to `platform`.
- `FALSE` and `UNKNOWN` rules contribute no witness.
- For `AND` with a `TRUE` result, each witness set is the union of the
  corresponding sets from every input.
- For `OR` with a `TRUE` result, each witness set is the union of the
  corresponding sets from only the `TRUE` inputs. Evidence from `FALSE` and
  `UNKNOWN` inputs is still retained, but is not an affirmative witness.
- Whenever an operator result is not `TRUE`, its witness sets are empty.
- `NOT` applies the truth table in §8 and always empties both witness sets.

Witness sets propagate through configuration operators by the same rules. A
negated absent vulnerable product therefore cannot create positive evidence.
Double negation preserves the truth value but does not recreate an affirmative
witness; a configuration whose truth depends only on negation cannot by itself
make the CVE `APPLICABLE`. This conservative evidence rule avoids presenting a
logical artifact as an affected component.

A `TRUE` vulnerable rule whose witness is later cleared by an operator or
negation MUST remain in evidence as a disqualified match, with the first
operator level that disqualified it. Platform matches and disqualified matches
MUST NOT be reported as positively affected software components.

## 10. Aggregate applicability

Classify each configuration using its final result, affirmative witnesses, and
every vulnerable rule in that configuration:

- **Applicable configuration**: result `TRUE` with at least one vulnerable
  witness.
- **Platform-only configuration**: result `TRUE`, no vulnerable witness, at
  least one platform witness, and every vulnerable rule in the configuration is
  `FALSE`. Having no vulnerable rules satisfies the last condition.
- **Unsupported-true configuration**: any other `TRUE` configuration. This
  includes a platform `TRUE` alternative combined with an `UNKNOWN` vulnerable
  rule, and a configuration whose vulnerable witness was cleared by negation.

The platform-only condition is deliberately stronger than witness emptiness.
For example, `OR(vulnerable=UNKNOWN, platform=TRUE)` is `TRUE` with only a
platform witness, but it is unsupported-true rather than platform-only. It MUST
NOT hide unresolved vulnerable applicability behind a negative decision.

This conservatism also applies to definitive-false disqualification. For
example, `OR(AND(vulnerable=TRUE, platform=FALSE), platform=TRUE)` remains
unsupported-true/`UNKNOWN` even though the vulnerable witness was cleared by a
`FALSE` sibling rather than an unknown one. The disqualified evidence retains
that definitive-false reason, but this revision does not promote a platform
alternative to `NOT_APPLICABLE` while any vulnerable rule itself is `TRUE`.

Aggregate configurations in source order without short-circuiting evidence:

1. `APPLICABLE`: at least one applicable configuration exists. Other unknown or
   false alternatives do not cancel a positive applicability result.
2. Otherwise, `UNKNOWN`: any configuration is `UNKNOWN` or unsupported-true.
3. Otherwise, `NOT_APPLICABLE`: at least one configuration exists and every
   configuration is either `FALSE` or platform-only.
4. Otherwise, `UNKNOWN`: no configurations exist.

The vulnerable witness MUST belong to the same configuration that is `TRUE`; a
raw product match in another false or unknown alternative is not positive
applicability evidence. A platform-only match cannot make a CVE `APPLICABLE`.

The aggregate result, every configuration result, and the witness identities
MUST be available in evidence. `NOT_APPLICABLE` applies only to the supplied
architecture, inventory declaration, and NVD snapshot. It MUST NOT be presented
as proof that the whole vehicle or item is permanently unaffected.

## 11. Maintenance-decision mapping

| Prior TARA state | Aggregate applicability | Decision |
| --- | --- | --- |
| CVE absent | `APPLICABLE` | `review_required` |
| CVE present | `APPLICABLE` | `no_review`, unless another update policy requires review |
| CVE absent | `NOT_APPLICABLE` | `no_review` with negative applicability evidence |
| CVE present | `NOT_APPLICABLE` | `review_required` for TARA/source conflict |
| Any | `UNKNOWN` | `unresolved` |

For `APPLICABLE`, “CVE present” means at least one existing reference to that
CVE targets at least one positively matched component. A reference attached
only to another component does not suppress review. For `NOT_APPLICABLE`, any
existing reference to the CVE in the evaluated item creates a conflict review,
including conflicts arising from closed inventory absence or platform-only
evaluation rather than version exclusion.

Positive matched components are derived only from vulnerable witnesses of
applicable configurations. Raw vulnerable-rule matches in false, unknown,
platform-only, or unsupported-true configurations MUST NOT change this set.

Malformed schema input MUST produce `InputError`. It MUST NOT be converted to
`unresolved`, because malformed data and valid-but-incomplete data are different
failure modes. No decision automatically rewrites the TARA, recalculates
ISO/SAE 21434 risk, or converts CVSS into risk.

The enrichment specification adds one optional overlay row: an
`absent -> present` KEV transition on an `APPLICABLE` CVE with an on-target TARA
reference changes the decision to `review_required` with rationale class
`kev_added`. It does not alter the rows above; `UNKNOWN`, rejection, and
negative-conflict rows retain precedence.

## 12. Evidence and report contract

Configuration-based recommendations retain the existing report
`schema_version: "1.0"`; this is an additive report extension. Existing fields
MUST NOT be renamed or removed. The following fields are REQUIRED in the
recommendation's `evidence` object for the configuration path:

- `inventory_mode`: `open` or `closed`;
- `applicability`: `APPLICABLE`, `NOT_APPLICABLE`, or `UNKNOWN`;
- `applicability_unknown`: `true` exactly when `applicability` is `UNKNOWN`;
- `configuration_evaluation`: the nested structure defined below;
- `source`: source name, CVE detail URL, published and last-modified values when
  available, plus `snapshot_id`, `snapshot_sha256`, `api_timestamp`, and
  `api_url`. Unsupplied snapshot fields are explicit `null`; a hash of reparsed
  or canonicalized JSON MUST NOT be presented as the raw snapshot hash.

`configuration_evaluation` is nested by configuration and node. Witness and
match identities are exactly `{"config_index", "node_index", "cpe_index"}`.
The following complete example defines the required keys and their scopes:

```json
{
  "configurations": [
    {
      "config_index": 0,
      "operator": "AND",
      "negate": false,
      "result": "TRUE",
      "reason": null,
      "vulnerable_witnesses": [
        {"config_index": 0, "node_index": 0, "cpe_index": 0}
      ],
      "platform_witnesses": [
        {"config_index": 0, "node_index": 1, "cpe_index": 0}
      ],
      "nodes": [
        {
          "node_index": 0,
          "operator": "OR",
          "negate": false,
          "result": "TRUE",
          "reason": null,
          "vulnerable_witnesses": [
            {"config_index": 0, "node_index": 0, "cpe_index": 0}
          ],
          "platform_witnesses": [],
          "rules": [
            {
              "config_index": 0,
              "node_index": 0,
              "cpe_index": 0,
              "match_criteria_id": "11111111-1111-1111-1111-111111111111",
              "criteria": "cpe:2.3:a:eclipse:mosquitto:2.0.10:*:*:*:*:*:*:*",
              "vulnerable": true,
              "version_start_including": null,
              "version_start_excluding": null,
              "version_end_including": null,
              "version_end_excluding": null,
              "result": "TRUE",
              "reason": "matched",
              "unsupported_attributes": [],
              "inventory_results": [
                {
                  "component_id": "COMP-EXAMPLE-SOFTWARE",
                  "software_kind": "hosted_software",
                  "installed_cpe": "cpe:2.3:a:eclipse:mosquitto:2.0.10:*:*:*:*:*:*:*",
                  "installed_version": "2.0.10",
                  "result": "TRUE",
                  "reason": "matched",
                  "descriptive_version": "2.0.10"
                }
              ]
            }
          ]
        },
        {
          "node_index": 1,
          "operator": "OR",
          "negate": false,
          "result": "TRUE",
          "reason": null,
          "vulnerable_witnesses": [],
          "platform_witnesses": [
            {"config_index": 0, "node_index": 1, "cpe_index": 0}
          ],
          "rules": [
            {
              "config_index": 0,
              "node_index": 1,
              "cpe_index": 0,
              "match_criteria_id": "22222222-2222-2222-2222-222222222222",
              "criteria": "cpe:2.3:o:linux:linux_kernel:5.10.70:*:*:*:*:*:*:*",
              "vulnerable": false,
              "version_start_including": null,
              "version_start_excluding": null,
              "version_end_including": null,
              "version_end_excluding": null,
              "result": "TRUE",
              "reason": "matched",
              "unsupported_attributes": [],
              "inventory_results": [
                {
                  "component_id": "COMP-EXAMPLE-OS",
                  "software_kind": "operating_system",
                  "installed_cpe": "cpe:2.3:o:linux:linux_kernel:5.10.70:*:*:*:*:*:*:*",
                  "installed_version": "5.10.70",
                  "result": "TRUE",
                  "reason": "matched",
                  "descriptive_version": "5.10.70"
                }
              ]
            }
          ]
        }
      ]
    }
  ],
  "positive_vulnerable_rules": [
    {"config_index": 0, "node_index": 0, "cpe_index": 0}
  ],
  "platform_matches": [
    {"config_index": 0, "node_index": 1, "cpe_index": 0}
  ],
  "disqualified_matches": []
}
```

`positive_vulnerable_rules` is the deduplicated union of vulnerable witnesses
from applicable configurations only. `platform_matches` is the deduplicated
union of platform witnesses from every `TRUE` configuration, including
applicable, platform-only, and unsupported-true configurations. Platform rules
in a `FALSE` or `UNKNOWN` final configuration do not enter `platform_matches`.
Both arrays contain only rule identities and are sorted by configuration, node,
and CPE indices. `disqualified_matches` remains a separate evidence view.

`configuration_evaluation.configurations` retains source order. A configuration
`operator` absent from normalized input is `null` in this evidence. Four range
keys are always present in rule evidence and use `null` when absent. Node and
configuration `reason` is `null` during normal operator evaluation. Only a
configuration may instead use `missing_configuration_operator`.

Rule and inventory-entry reasons are `matched`, `no_compatible_product`,
`version_outside_rule`, `malformed_cpe`, `unsupported_cpe`, `unknown_version`,
`nonnumeric_version`, or `unsupported_version_constraint`. `no_compatible_product`
is a rule-level reason and does not appear on an inventory entry.

Only compatible inventory entries with a computed result appear in
`inventory_results`; non-compatible entries are not evaluated and have no
implicit `FALSE` evidence. Intrinsic rule failures that preclude entry
evaluation produce an empty `inventory_results` array. Rule-level reason
selection follows §7.3.

`inventory_results[].installed_version` is the version component parsed from
`installed_cpe` and actually used by the matcher. `descriptive_version` is the
architecture's `kernel_version` when present, otherwise its `version`, or `null`
when neither exists. The two fields MUST NOT be substituted for each other.

Each disqualified match contains its rule identity, a `level` of `node` or
`configuration`, and one reason: `negated`, `node_false`, `node_unknown`,
`configuration_false`, or `configuration_unknown`. The first operator level
that cleared the witness determines both fields; `negated` uses `level` to
distinguish node from configuration negation. These reasons do not appear on a
normal node result. When a missing configuration operator clears a witness,
the disqualified match uses `level: "configuration"` and
`reason: "configuration_unknown"`; the configuration result's
`missing_configuration_operator` reason retains the more specific cause.

Adding a future reason requires updating this section and consumer tests. Free
text MAY supplement `reason`, but MUST NOT replace it.

For compatibility, `matched_components`, `matched_software`, and
`matched_cpe_rules` remain arrays and are derived only from positive vulnerable
witnesses on the configuration path. `matched_components[].matched_by` is
`["configurations"]`. Configuration-path `matched_software` entries retain the
descriptive `version` field and add `cpe_version` for the version used in
matching. Configuration-path `matched_cpe_rules` and `excluded_software` entries
add `config_index`, `node_index`, `cpe_index`, `kind`, `installed_cpe`, and
`descriptive_version`; their `installed_version` is the CPE version used by the
matcher.

`excluded_software` contains `FALSE` compatible entries only from
`vulnerable: true` rules whose aggregate result is `FALSE`. Platform-rule
results, including `FALSE`, remain only in `configuration_evaluation` and MUST
NOT be presented as vulnerable-product exclusions. A `FALSE` entry masked by
another entry's `TRUE` or `UNKNOWN` remains only in `inventory_results`. The
same component MAY occur in matched and excluded arrays for different
vulnerable rules; these are rule-level evidence views, not contradictory
component states. `excluded_software` is not the sole negative applicability
evidence. Closed absence has no excluded entries, and platform-only
classification is always determined by `configuration_evaluation`, even when
vulnerable version exclusions also populate `excluded_software`.

`unresolved_identifiers` retains its existing `{components, cpes}` shape; the
structured configuration evaluation is authoritative for detailed unknowns.
`evidence.applicability_unknown` is REQUIRED on the configuration path and
equals `applicability == "UNKNOWN"`, including `configurations: []`. Legacy
paths retain their existing flag behavior.

Detailed evidence arrays MUST be sorted by configuration index, node index, CPE
index, component ID, software kind, and installed CPE, in that order.
On the configuration path only, compatibility views use these deduplication
keys and sort lexicographically by the same tuple, with numeric indices compared
numerically and `null` sorted before non-null strings. Legacy compatibility
views retain their existing shapes, deduplication, and order; this table does
not add missing fields or reorder legacy results:

| View | Deduplication and sort key |
| --- | --- |
| `matched_components` | `(component_id)` |
| `matched_software` | `(component_id, kind, cpe, version)` |
| `matched_cpe_rules` | `(config_index, node_index, cpe_index, component_id, kind, cpe, match_criteria_id, installed_cpe, descriptive_version)` |
| `excluded_software` | Same key as `matched_cpe_rules` |
| `unresolved_identifiers.components` | Component identifier string |
| `unresolved_identifiers.cpes` | CPE string |

For configuration-path `matched_software`, `version` in this key is the
architecture's descriptive version. Distinct architecture entries with the same
component/kind/CPE but different descriptive versions are intentionally
retained. `cpe_version` is derived from `cpe`, so it cannot distinguish those
entries and is not a separate key component.

Repeated evaluation with identical inputs and inventory mode MUST produce
byte-identical report JSON after formatting. Reports MUST NOT include evaluation
timestamps or random identifiers.

## 13. Errors and limits

- Missing required configuration `nodes`, node `operator` or `cpeMatch`, or rule
  `vulnerable`, `criteria`, or `matchCriteriaId` MUST be an `InputError` at the
  adapter or change-validation boundary, before evaluation. Empty, malformed,
  or non-UUID `matchCriteriaId` values are also `InputError`s. Configuration
  `operator` is OPTIONAL: absence with one node uses that node; absence with
  multiple nodes produces `UNKNOWN` with `missing_configuration_operator`.
- Every source index is REQUIRED and MUST be a non-boolean integer equal to its
  zero-based array position. Negative, non-integer, duplicate, noncontiguous, or
  position-mismatched indices and duplicate rule-identity tuples are
  `InputError`s.
- An operator outside `AND`/`OR`, a `configurations`, `nodes`, or `cpeMatch`
  value that is not an array when the field is present, a non-object
  configuration/node/rule, or a non-string CPE/range bound MUST be an
  `InputError`.
- A non-boolean `vulnerable` or `negate`, including explicit `null`, MUST be an
  `InputError`.
- Empty `nodes` or `cpeMatch` MUST be an `InputError`. Although schema-valid,
  an empty nested expression has no defined operator semantics. In contrast,
  missing/empty top-level NVD configurations represent valid-but-incomplete
  applicability evidence and normalize to `configurations: []`/`UNKNOWN`.
- A change without the `configurations` key follows legacy dispatch in §6.
- A string-valued but malformed CPE or unsupported product identity has
  `UNKNOWN` rule applicability, not an `InputError`. Specific unsupported
  attributes follow the conjunctive rule in §7.1.
- Mixing `configurations` with any legacy applicability field is an
  `InputError`; neither representation is silently ignored.
- A node containing `children` is an `InputError` under pinned schema 2.2.4.
  Other unknown extension fields MUST NOT change the result.

- A present `source_snapshot` object with missing or additional keys, a
  non-object value, a value that is neither a nonempty string nor `null`, or a
  non-null `sha256` that is not exactly 64 hexadecimal characters is an
  `InputError`. Omitting the entire field instead follows §6's null defaults.
- An open inventory MUST remain the default. Invalid inventory modes and
  inconsistent closed declarations MUST be `InputError`s.
- All changes MUST be validated before any recommendation is evaluated or
  emitted. Before output writing begins, an input, conversion, or validation
  `InputError` produces no report, TARA overlay, or converted output file. Each
  successfully written file MUST contain complete serialized JSON, never a
  partial document.
- Requesting both `--output` and `--tara-output` is NOT command-atomic in this
  iteration. A later overlay-specific error MAY leave a complete report file,
  but MUST NOT leave a partial overlay. Atomic multi-file staging/rename remains
  the separate lower-priority engineering item in `ROADMAP.md`.

## 14. Implementation interfaces and migration

### 14.1 Public entry points

The inventory mode is keyword-only in Python and defaults to `open`:

```python
evaluate_changes(tara, architecture, changes, *, inventory_mode="open")
evaluate_dataset(
    tara, architecture, dataset, changes_document=None, *, inventory_mode="open"
)
```

`MaintenanceBaseline` accepts the same keyword-only option so its architecture
validation and evaluation cannot use different modes. `evaluate_dataset` passes
that exact mode to every internal `evaluate_changes` call; there is no second
mode override.

Both `tara-maintenance` and `tara-maintenance-evaluate` accept
`--inventory-mode {open,closed}`. JSON configuration accepts optional
`inventory_mode: "open" | "closed"` under existing configuration
`schema_version: "1.0"`; this is an additive config extension. CLI value, then
config value, then `open` defines precedence. Invalid values follow the existing
`InputError`/CLI diagnostic contract.

The Pi tool exposes the same optional enum and forwards it to the Python CLI.
Its tool description and prompts MUST describe configuration semantics and the
default open inventory. Existing callers that omit the field retain open-mode
behavior.

`nvd_to_changes` accepts optional keyword-only provenance:

```python
nvd_to_changes(document, *, provenance=None)
```

When supplied, provenance requires nonempty string fields `snapshot_id`,
`sha256`, `api_timestamp`, and `source_url`. The mapping is:

| Provenance | Manifest source | `change.source_snapshot` | `evidence.source` |
| --- | --- | --- | --- |
| `snapshot_id` | `<dataset_id>/<file>` | `snapshot_id` | `snapshot_id` |
| `sha256` | record `sha256` of raw bytes | `sha256` | `snapshot_sha256` |
| `api_timestamp` | record `api_timestamp` | `api_timestamp` | `api_timestamp` |
| `source_url` | record `source_url` | `api_url` | `api_url` |

`api_timestamp` is the NVD API response timestamp recorded in the manifest, not
`retrieved_at`, CVE `lastModified`, file mtime, or evaluation time.
`evidence.source.url` remains the CVE detail-page URL; `api_url` preserves the
API request URL. The adapter propagates provenance without recomputing hashes.

`tara-maintenance-nvd` MUST accept `--manifest <path>`. Manifest records resolve
relative to the manifest's parent. Every input file MUST match exactly one
record by resolved path; missing, duplicate, or ambiguous matches are
`InputError`s. Before parsing, the CLI hashes the raw input bytes and rejects a
SHA-256 mismatch. It then constructs the provenance above. This CLI verification
does not make the pure adapter responsible for filesystem hashing.

Output order is the input argument order, not manifest-record order. The CLI
concatenates each input's converted vulnerabilities in that argument order and
preserves `vulnerabilities[]` order within each document. The manifest is only
a provenance lookup. Evaluation report `recommendations[]` likewise preserves
the input `changes[]` order. Reversing input arguments therefore reverses their
change blocks deterministically without sorting by CVE or manifest order.

The tracked artifact is regenerated in scope with:

```bash
tara-maintenance-nvd \
  --manifest experiments/datasets/nvd-bbw/manifest.json \
  experiments/datasets/nvd-bbw/CVE-*.json \
  --output experiments/datasets/nvd-bbw/changes.json
```

Regenerated tracked changes MUST contain non-null snapshot provenance. Conversion
without `--manifest` remains available for other inputs but emits null snapshot
fields. Incremental NVD retrieval remains a separate roadmap item.

### 14.2 Internal boundaries

- `nvd.py` validates raw NVD shape and performs order-preserving normalization
  of the defined fields plus provenance propagation. The raw snapshot remains
  the lossless record. The adapter does not evaluate applicability.
- `cpe.py` remains the shared product/version primitive. Configuration-specific
  guards and cross-entry aggregation wrap it without changing legacy matching.
- The configuration evaluator is a deterministic pure internal component. It
  returns truth values, witnesses, and ordered rule evidence; it performs no
  file, network, CLI, TARA, or report output operations.
- `baseline.py` validates every change before evaluation, dispatches by presence
  of `configurations`, maps aggregate applicability to maintenance decisions,
  and derives compatibility evidence fields.
- `evaluate.py` recognizes structured configuration evidence for
  `evidence_supported` while preserving the legacy evidence path. Expected
  components continue to mean positively affected components.
- Tracked `experiments/datasets/nvd-bbw/changes.json` is regenerated using the
  manifest command above; it MUST NOT remain a stale flattened artifact.

### 14.3 Consumer-visible test binding

- Add focused raw NVD configuration fixtures under
  `experiments/datasets/nvd-configuration/`; use explicit synthetic closed
  declarations rather than modifying the BBW completeness claim.
- `tests/test_nvd_configurations.py` exercises acceptance tests 1–25 and 27 via
  `nvd_to_changes` plus `evaluate_changes` or the real CLI. Pure operator-helper
  unit tests MAY supplement but MUST NOT replace these public-path tests.
- `tests/test_nvd.py` covers test 26 and the manifest regeneration/provenance
  path, including raw-hash mismatch, unmatched, duplicate, and ambiguous input
  matches, multi-input argument order, and null provenance without a manifest.
- `tests/test_baseline.py` covers test 28 and per-component existing-reference
  behavior on both representations.
- Configuration, CLI, evaluation-metric, and Pi tests cover inventory precedence,
  `evaluate_dataset` forwarding, closed-declaration errors, compatibility
  evidence, and schema stability.
- The adversarial minimum includes a vulnerable product matching while an AND
  platform is absent: open produces `UNKNOWN`/`unresolved`, validated closed
  produces `NOT_APPLICABLE`/`no_review`, and neither reports a positive affected
  component. A second required case is `OR(platform=TRUE, vulnerable=UNKNOWN)`,
  which MUST produce `UNKNOWN`/`unresolved` in both inventory modes.

Full CPE 2.3 attribute matching, online CPE Dictionary lookup, alias inference,
and official NVD JSON Schema validation are outside this implementation item.
Syntax validation and conservative handling of unsupported attributes remain in
scope as defined in §7.1.

## 15. Acceptance-test matrix

An implementation is complete for this specification only when all following
consumer-visible tests pass.

### Rule and operator tests

1. Exact vulnerable CPE match produces `APPLICABLE`, including case-variant
   part/vendor/product and a version case variant such as rule `2.0.10-RC1`
   versus installed `2.0.10-rc1` under configuration-path matching.
2. Wildcard version with an inclusive range produces `APPLICABLE`.
3. Each exclusive boundary rejects equality.
4. Boundary subtests cover all of the following: nonnumeric range versions,
   N/A rule with installed wildcard, and exact/N/A rules combined with ranges
   produce `UNKNOWN`; malformed CPE syntax, `?`/partial/escaped-literal/other
   parts, and the invalid `\-` escape produce `malformed_cpe`; full wildcard/N-A
   parts, CPE 2.2, and wildcard/partial/N-A vendor or product identities produce
   `unsupported_cpe`.
   Escaped `\*` and `\?` are legal literals in exact product/version matches;
   an unescaped hyphen inside a value such as `foo-bar` is also literal.
   Supported-field matches with specific unsupported attributes produce
   `unsupported_cpe`; a definitive supported-version mismatch remains `FALSE`.
   None of these rule-level CPE outcomes is an `InputError`.
5. `AND(TRUE, FALSE)` is `FALSE`.
6. `AND(FALSE, UNKNOWN)` is `FALSE`.
7. `AND(TRUE, UNKNOWN)` is `UNKNOWN`.
8. `OR(TRUE, UNKNOWN)` is `TRUE`.
9. `OR(FALSE, UNKNOWN)` is `UNKNOWN`.
10. `NOT(UNKNOWN)` is `UNKNOWN`.
11. Double negation preserves the original truth result.

Test 11 concerns truth only; affirmative witnesses follow §9 and MUST NOT be
invented by negation.

### Configuration tests

12. Configuration AND combines vulnerable product and required platform.
13. Node OR permits alternative vulnerable products.
14. Multiple configurations act as alternatives.
15. Configuration negation and node negation are applied at the correct level;
    disqualified matches retain the first disqualifying `level` and `reason`.
16. A platform-only match with every vulnerable rule `FALSE` produces negative
    applicability without vulnerable-component evidence.
    `OR(platform=TRUE, vulnerable=UNKNOWN)`,
    `OR(AND(vulnerable=TRUE, platform=UNKNOWN), platform=TRUE)`, and
    `OR(AND(vulnerable=TRUE, platform=FALSE), platform=TRUE)` instead produce
    `UNKNOWN`/`unresolved`, never `NOT_APPLICABLE`/`no_review`. Platform-only
    and unsupported-true cases retain their platform witness in
    `platform_matches` and have empty `positive_vulnerable_rules`.
17. A negated absent vulnerable product does not create positive evidence; a
    resulting unsupported-true configuration aggregates to `UNKNOWN` with empty
    `positive_vulnerable_rules` and `platform_matches` when no unnegated `TRUE`
    platform witness exists.
18. Open absence produces `UNKNOWN`, including an ignored false/malformed
    completeness declaration. Validated closed absence produces `FALSE`;
    undeclared closed mode, non-object components/OS/hosted entries, non-array
    `hosted_software`, and missing, malformed, wildcard, partial-wildcard, or
    N/A identities produce `InputError` without silent skipping.
19. Missing configuration operator with multiple nodes produces `UNKNOWN` with
    configuration reason `missing_configuration_operator`; a cleared vulnerable
    witness produces a configuration-level `configuration_unknown` disqualified
    match. A single-node configuration without an operator evaluates normally;
    a missing node operator is `InputError`.
20. Empty normalized configurations and missing NVD source configurations both
    produce `UNKNOWN` with `evidence.applicability_unknown: true`; a change
    without the key selects legacy dispatch and retains legacy flag behavior.

### Maintenance and regression tests

21. New applicable CVE requires review.
22. New not-applicable CVE produces `no_review` with negative applicability
    evidence, including closed-absence and closed-absence-driven platform-only
    cases without `excluded_software`. An open platform-only case MAY also
    contain vulnerable version exclusions. A `FALSE` platform rule appears only
    in `configuration_evaluation`, never in `excluded_software`.
23. Existing not-applicable CVE produces conflict review.
24. Any unknown applicability produces `unresolved`.
25. Structurally malformed changes, mixed representations, empty nested
    nodes/cpeMatch, invalid or duplicate source indices, duplicate rule
    identities, empty/invalid UUIDs, invalid `source_snapshot` shapes or SHA-256
    values, and node `children` produce `InputError` and no partial report;
    malformed CPE strings instead follow test 4. With
    both output options, pre-output validation errors create neither file; an
    induced later overlay error leaves no partial overlay and any existing
    report is complete JSON, without asserting command-level atomicity.
26. The eight existing real NVD cases retain their expected decisions after
    migration to full configuration evaluation.
27. Repeated input produces byte-identical report JSON. Source order is retained
    with duplicate criteria and distinct rule identities; evidence sorting,
    indices, and provenance are deterministic, with no evaluation timestamp or
    random identifier. Subtests cover mixed UNKNOWN entry reasons, multi-input
    argument order independent of manifest order, null snapshot fields without
    a manifest, duplicate/unsorted compatible entries for every compatibility
    sort key, retention of same-CPE entries with distinct descriptive versions,
    and an architecture descriptive version that differs from the CPE version
    used in `installed_version`/`cpe_version`.
28. Flat legacy inputs retain existing behavior when no configuration field is
    present, including legacy compatibility-view shapes, deduplication, and
    ordering without configuration-only fields. An explicit `update=rc1`
    divergence fixture has installed version `5.9.0`: configuration evaluation
    is `UNKNOWN`, while the legacy path keeps its documented update-ignoring
    result.

## 16. Implementation and documentation gates

Before the roadmap item can be marked complete:

- Add ADR 0004 for full configuration evaluation and mark ADR 0003 superseded in
  the relevant applicability sections; retain its numeric-range decisions.
- Keep raw NVD snapshots and add focused synthetic configuration fixtures.
- Run all existing Python and Node tests and both Pi experiment scenarios.
- Update `README.md`, `experiments/README.md`, Pi prompts/tool schema, and the
  tracked regeneration command when behavior or commands change.
- Update the coverage matrix from "specified" to "covered" only after all
  acceptance tests pass.
- Record before/after metrics and any changed real-CVE decisions in the
  iteration log.
- Preserve unresolved as a separate result and do not claim real-world validity
  from synthetic operator tests alone.
