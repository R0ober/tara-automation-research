# NVD existing-CVE update detection specification

Status: Implemented

Date: 2026-12-02
Last revised: 2026-12-03

## 1. Purpose

This specification defines how the maintenance subproject must detect and
review content updates between two NVD CVE API 2.0 snapshots of the same CVE.
Its goal is to prevent an existing TARA reference from suppressing new status,
CVSS, CISA, description, or applicability evidence while preserving
reproducible before/after provenance.

The detection result is deterministic review evidence. It is not an automatic
TARA rewrite, an ISO/SAE 21434 risk calculation, or proof that an attack is
feasible.

The implementation and design rationale are recorded in
[ADR 0005](../decisions/0005-nvd-cve-update-detection.md).

## 2. Normative language

The words MUST, MUST NOT, REQUIRED, SHOULD, MAY, and OPTIONAL are interpreted
according to RFC 2119. REQUIRED is synonymous with MUST. `UNKNOWN` remains an
applicability result, not an exception. `InputError` denotes malformed input or
an invalid snapshot pair, not valid-but-incomplete vulnerability evidence.

## 3. Normative sources

- [NVD CVE API 2.0 JSON schema version 2.2.4](https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema),
  definitions `cve_item`, `cvss-v40`, `cvss-v31`, `cvss-v30`, `cvss-v2`,
  `lang_string`, `config`, `node`, and `cpe_match`, retrieved 2026-12-02.
- [NVD CVE API documentation](https://nvd.nist.gov/developers/vulnerabilities),
  especially the documented behavior and limits of `lastModified` and the
  `lastModStartDate`/`lastModEndDate` retrieval parameters.
- [NVD vulnerability status documentation](https://nvd.nist.gov/vuln/vulnerability-status),
  including the distinction between CVE List and NVD statuses and the meaning
  of `Rejected`.
- [NVD configuration semantics specification](nvd-configuration-semantics.md)
  for normalized configurations, source indices, applicability evaluation,
  provenance, and existing maintenance-decision behavior.
- ADR 0003 and ADR 0004 for offline snapshots and deterministic applicability.

NVD notice: this product uses data from the NVD API but is not endorsed or
certified by the NVD.

## 4. Terminology and official data shape

### 4.1 Snapshot pairs and TARA references

Implementations MUST distinguish:

- **Snapshot-existing**: both a declared previous raw snapshot and a current raw
  snapshot are available for the same CVE. This permits a before/after
  comparison and does not itself imply any TARA reference state.
- **Reference anywhere**: the evaluated TARA contains at least one reference to
  the CVE anywhere in the item, regardless of its component target or current
  applicability. This includes off-target references and references under
  `UNKNOWN`. Rejection conflicts and `NOT_APPLICABLE` conflicts use this term.
- **On-target reference**: for a current `APPLICABLE` result, at least one
  reference to the CVE targets at least one positively matched component as
  defined by the configuration-semantics specification. Only this reference
  state suppresses review for unchanged applicable content.

An off-target reference is always reference anywhere and is never an on-target
reference for the current `APPLICABLE` evaluation. `UNKNOWN` does not erase a
reference anywhere, but produces no positive component that could establish an
on-target reference. A TARA reference without a previous snapshot has no update
comparison and MUST NOT be described as unchanged.

### 4.2 Compared raw fields

The comparison operates on the raw `cve` object in each NVD API response. The
monitored source fields are:

```text
vulnerabilities[0].cve
  id                    pair identity; not a content-change field
  lastModified          modification metadata
  vulnStatus            NVD status
  descriptions[]        all language/value entries
  metrics
    cvssMetricV40[]     complete CVSS v4.0 entries
    cvssMetricV31[]     complete CVSS v3.1 entries
    cvssMetricV30[]     complete CVSS v3.0 entries
    cvssMetricV2[]      complete CVSS v2 entries
  cisaExploitAdd        CISA KEV evidence
  cisaActionDue         CISA KEV evidence
  cisaRequiredAction    CISA KEV evidence
  cisaVulnerabilityName CISA KEV evidence
  configurations[]      applicability expression defined by the existing spec
```

The existing normalized `changes.json` representation is not sufficient as the
sole comparison input: the current adapter retains the English summary and CISA
fields but does not retain every CVSS entry or every language description.
Implementations MUST compare the raw records or an equally lossless projection
of all fields in this section.

### 4.3 `lastModified` is not a content hash

NVD documents that `lastModified` does not change when a previously associated
CPE record is modified or when a newly published CVE moves to `Undergoing
Analysis`. Therefore:

- Equal `lastModified` values MUST NOT skip comparison of the other monitored
  fields.
- A changed `lastModified` value MUST NOT by itself prove that security-relevant
  content changed.
- Different raw SHA-256 hashes MUST NOT by themselves prove that monitored
  content changed; formatting and unmonitored fields can differ.
- `lastModified` MUST NOT be used to reorder an explicitly supplied snapshot
  pair or as a substitute for immutable raw snapshot provenance.

## 5. Scope

In scope:

- Explicit offline comparison of one previous and one current raw NVD response
  containing the same single CVE.
- Immutable previous/current provenance and raw SHA-256 verification through
  manifests.
- Deterministic comparison of `lastModified`, status, all CVSS versions supplied
  by the NVD schema, all four CISA fields, all descriptions, and complete
  applicability configurations.
- Field-level before/after evidence and a declared review policy for every
  monitored field.
- Additive propagation through the normalized change document, deterministic
  maintenance report, evaluation output, TARA review overlay, and Pi view.
- Consumer-visible synthetic snapshot-pair tests and preservation of all
  existing decisions for inputs without update evidence.

Out of scope:

- Online retrieval, incremental discovery, scheduling, retries, or rate limits.
  These belong to the separate reproducible-ingestion roadmap item.
- Automatic selection of a previous snapshot from a large snapshot store. The
  initial interface takes an explicit pair; a later ingestion layer MAY select
  and supply that pair.
- Batch reconciliation of current-only or previous-only CVE IDs. A missing
  current record MUST NOT be interpreted as rejection or withdrawal.
- Official JSON Schema validation as a separate workflow. Structural validation
  required for safe comparison remains in scope.
- Reference, CWE/weakness, CVE-tag, `affected`, `published`, evaluator-comment,
  vendor-comment, source-identifier, and SSVC update policies.
- OpenCTI, CISA KEV or EPSS feeds separate from the CISA fields embedded in the
  NVD record.
- CVSS-to-ISO/SAE-21434 conversion, automatic risk-rating changes, automatic
  attack-tree changes, exploitability proof, and automatic deletion of rejected
  CVE references.
- Full CPE 2.3 matching beyond the existing configuration evaluator.

Raw snapshots remain the lossless records even when a field is outside this
iteration's comparison policy. `no_monitored_change` MUST NOT be presented as a
claim that every field in the raw CVE record is unchanged.

## 6. Snapshot and pairing contract

### 6.1 Immutable snapshots and provenance mapping

Each input snapshot MUST remain unchanged. The pure Python API accepts previous
and current provenance objects with exactly the same four input fields as
`nvd_to_changes`; all values MUST be nonempty strings:

```json
{
  "snapshot_id": "nvd-history-2026-11/CVE-2024-3935.json",
  "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "api_timestamp": "2026-11-22T09:54:47.091",
  "source_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3935"
}
```

Here `source_url` is the NVD API request URL, not the CVE detail-page URL in the
top-level change's `source_url`. The manifest-to-input-to-output mapping is:

| Manifest source | Python provenance input | Emitted `source_snapshot` |
| --- | --- | --- |
| `<dataset_id>/<file>` | `snapshot_id` | `snapshot_id` |
| `sha256` | `sha256` | `sha256` |
| `api_timestamp` | `api_timestamp` | `api_timestamp` |
| `source_url` | `source_url` | `api_url` |

Thus the Python API does NOT accept `api_url` as an input alias. The emitted
previous/current evidence objects and the current change's top-level
`source_snapshot` contain exactly `snapshot_id`, `sha256`, `api_timestamp`, and
`api_url`.

`sha256` MUST contain exactly 64 hexadecimal characters and identify the exact
raw input bytes, not reserialized or canonicalized JSON. `api_timestamp` is the
NVD API response timestamp recorded in the manifest, not file mtime,
`lastModified`, retrieval time, or comparison time. Both snapshot IDs and hashes
MUST appear in update evidence.

Every snapshot used as a comparison baseline MUST remain available after a new
snapshot is added. A storage layer MAY deduplicate identical raw bytes by hash,
but MUST NOT overwrite the only raw artifact identified by previous provenance.

### 6.2 Single-CVE pair

The initial comparison unit is one pair of NVD API 2.0 documents. In each
document, `vulnerabilities` MUST be an array containing exactly one element;
that element MUST be an object containing a `cve` object. A missing or non-array
`vulnerabilities`, a zero- or multi-element array, a non-object element, or a
missing/non-object `cve` is an `InputError`. These are the complete structural
pairing conditions; duplicate records are simply a multi-element array, and an
empty current array is the zero-element case.

ASCII uppercase normalization maps only ASCII `a` through `z` to `A` through
`Z`; it MUST NOT use Unicode-dependent case conversion. After that
normalization, each `cve.id` MUST match `^CVE-[0-9]{4}-[0-9]{4,}$`, and the two
normalized IDs MUST be identical. Any other character or format is an
`InputError`. The emitted current change uses the normalized uppercase ID in
both `cve_id` and its `NVD-<CVE-ID>` change ID.

The diff entry point performs this normalization on a parsed copy before calling
the shared adapter. Raw input bytes remain unchanged, and the existing general
`nvd_to_changes` API retains its current ID behavior. A normalized pair-ID
mismatch is an `InputError`. The comparator MUST NOT invent a new-CVE or
withdrawal event from an unpaired record. Current-only and previous-only batch
handling requires a separate ingestion contract.

The caller explicitly declares which document is previous and which is current.
The comparator MUST NOT swap them based on timestamps. Equal `lastModified`
values are valid; differing monitored content must still be compared.

### 6.3 Manifest verification

The update-detection CLI MUST require a manifest for each input and MUST reuse
the existing converter's manifest semantics rather than defining a second
layout. A manifest root is an object with a nonempty string `dataset_id` and a
`records` array. Every record is an object with:

- a nonempty string `file`;
- a 64-hexadecimal-character `sha256`;
- nonempty string `source_url` and `api_timestamp` values required by update
  provenance;
- OPTIONAL `cve_id` and `last_modified` metadata.

Each `file` resolves as `(manifest.parent / file).resolve()`, so a relative path
is relative to the manifest's parent, never the caller's working directory.
Each input path MUST match exactly one record by that resolved path, and its raw
bytes MUST match the record's SHA-256 before parsing or comparison. Missing,
duplicate, ambiguous, malformed, or hash-mismatched records are `InputError`s.

When a record contains `cve_id`, it MUST be a string and, after the ASCII
normalization in §6.2, MUST equal the normalized raw `cve.id`. When it contains
`last_modified`, it MUST be a string exactly equal to raw `cve.lastModified`.
Absent optional metadata remains accepted for compatibility; present mismatches
are `InputError`s and MUST NOT be silently ignored.

The emitted `snapshot_id` is `<dataset_id>/<file>`. Previous and current
manifests MAY be the same file when it contains both records. Manifest record
order MUST NOT determine comparison output or select the snapshot pair.

## 7. Monitored comparison views

Before comparison, the implementation MUST construct the following normalized
views. For fields other than configurations, the same view is used for
equivalence and before/after evidence. Configurations have distinct source and
equivalence representations in §7.5 and §8.4; evidence MUST NOT use the
equivalence representation.

### 7.1 Scalar metadata

| Normalized field | Raw source | Comparison |
| --- | --- | --- |
| `last_modified` | `cve.lastModified` | Exact source string; required nonempty string |
| `vulnerability_status` | `cve.vulnStatus` | Exact source string; absent becomes `null` |

No case folding, whitespace trimming, timezone conversion, or timestamp
arithmetic is applied to these comparison values. Source timestamps remain
available verbatim for analyst review.

### 7.2 CVSS

The `cvss` view is `null` when all four supported CVSS arrays are absent or
empty. Otherwise it is an object containing exactly these keys, each holding an
array, with an absent source array normalized to `[]`:

```json
{
  "v40": [],
  "v31": [],
  "v30": [],
  "v2": []
}
```

Every array entry MUST be compared as a complete JSON object, including
`source`, `type`, all of `cvssData`, and supplied severity, exploitability,
impact, and version-specific auxiliary fields. Comparing only a base score or
only an NVD-primary metric is insufficient. Primary and secondary entries and
entries from every source remain distinct.

SSVC data under `metrics.ssvcV203` is not part of the `cvss` view. Other metric
extensions MUST NOT affect the result until this specification is revised.

### 7.3 CISA

The `cisa` view is `null` when all four raw CISA fields are absent. Otherwise it
contains exactly all four keys, with an absent source value normalized to
`null`:

```json
{
  "exploit_added": "2022-04-25",
  "action_due": "2022-05-16",
  "required_action": "Apply updates per vendor instructions.",
  "vulnerability_name": "Linux Kernel Privilege Escalation Vulnerability"
}
```

Every supplied value MUST be a string. Dates are compared as their exact source
strings. CISA removal is a content change, not proof that exploitation ceased.

### 7.4 Descriptions

The `descriptions` view contains every raw entry in this shape:

```json
{"lang": "en", "value": "Source description"}
```

No language translation, Unicode normalization, whitespace normalization, case
folding, summarization, or English-only filtering is permitted. All languages
are compared. A non-English-only change is still monitored content.

### 7.5 Source configuration view

The **source_configuration_view** is exactly the shared adapter's normalized
representation and follows the configuration-semantics specification. It MUST
preserve:

- configuration, node, and CPE-rule source indices;
- original `matchCriteriaId` UUID letter case;
- absent version-bound keys as absent, rather than adding null-valued keys;
- an absent optional configuration `operator` as absent;
- configuration/node operators and negation;
- `vulnerable`, `criteria`, all supplied version bounds, and
  vulnerable/non-vulnerable/platform rules;
- missing or empty top-level configurations normalized to `[]`.

This view is REQUIRED for configuration before/after evidence and for
`configurations.after == change.configurations`. It is not the canonicalized
comparison view defined in §8.4.

Node `children` remains an `InputError` under pinned schema 2.2.4. Unknown
extension fields MUST NOT affect comparison until their semantics are defined.

## 8. Equivalence and difference detection

### 8.1 General JSON equality

Object member order is insignificant. Parsed JSON values are compared by value;
different lexical formatting of the same JSON number is not a content update.
Strings are exact unless a field-specific rule below says otherwise.

The comparison MUST be deterministic and MUST NOT use file mtime, current time,
random identifiers, network data, or an LLM.

### 8.2 Ordered and unordered arrays

Array order is insignificant for:

- CVSS entries within each version-specific array;
- description entries;
- configurations, nodes within a configuration, and CPE rules within a node.

These arrays are compared as **multisets**: sorting or recursive canonicalization
MAY ignore order, but MUST preserve duplicate multiplicity. Adding or removing
an identical duplicate therefore remains a difference. Object members inside
an entry retain the general object-order rule.

No other source array is implicitly declared unordered by this specification.

### 8.3 CVSS and description canonicalization

CVSS entries are compared as complete objects after recursively removing object
member order and array-entry order only where §8.2 applies. Two entries from
different sources or with different `type` values MUST NOT be coalesced.

Descriptions are compared by their complete `(lang, value)` objects. Language
case or whitespace is not normalized. Reordering translations is not a change;
adding, removing, or modifying a translation is a change.

### 8.4 Equivalence configuration view

The **equivalence_configuration_view** is derived from the
source_configuration_view and exists only for equality/difference detection.
It MUST NOT be emitted as source evidence or substituted for top-level
`change.configurations`.

For equivalence only, this derived view:

- removes `config_index`, `node_index`, and `cpe_index`, because these encode
  source position rather than applicability content;
- applies `negate: false` when absent;
- supplies `null` for each absent version bound;
- compares `matchCriteriaId` case-insensitively through lowercase UUID
  canonicalization;
- keeps an absent optional configuration `operator` distinct from a supplied
  operator, even when current evaluation of a single-node configuration would
  produce the same result.

All other fields, including `criteria`, `vulnerable`, node operator, and range
bounds, remain significant. The `matchCriteriaId` value also remains
significant except for hexadecimal letter case. Array multiset rules apply at
all three levels, and duplicate rules are not discarded.

Configuration before/after evidence MUST instead contain the complete
source_configuration_view trees, including original indices, UUID letter case,
and absent-key shapes. The comparator MUST NOT emit index-stripped,
null-defaulted, or UUID-lowercased equivalence trees as if they were source
evidence.

This is a content comparison, not proof of a semantic applicability transition.
A rule difference MUST NOT be described as `APPLICABLE` becoming
`NOT_APPLICABLE`, or the reverse, unless both snapshots are separately evaluated
against the same architecture and inventory mode. Such dual evaluation is
OPTIONAL additive evidence in this iteration; the current snapshot's evaluation
remains REQUIRED for the maintenance decision.

### 8.5 Field difference operation

Each monitored field produces at most one difference entry:

- `added`: normalized before value is `null` and after value is non-null;
- `removed`: before is non-null and after is `null`;
- `modified`: both values differ and neither operation above applies.

For arrays and configuration trees, an empty array is a value, not the `null`
absence marker. Consequently `[]` to a nonempty array is `modified`.

`last_modified` and `vulnerability_status` are scalar differences. `cvss`,
`cisa`, and `descriptions` use their normalized §7 views for before/after
evidence. `configurations` uses the source_configuration_view, never the
equivalence_configuration_view. Each field produces one field-level entry with
complete before/after values; a JSON Patch or changed-subkey list MAY be
additive but MUST NOT replace those complete values.

## 9. Update classification and review policy

### 9.1 Fixed field order

Reports and change documents use this canonical field order wherever changed
fields or difference entries are listed:

1. `last_modified`
2. `vulnerability_status`
3. `cvss`
4. `cisa`
5. `descriptions`
6. `configurations`

Input object member order and source array order MUST NOT change this output
order.

### 9.2 Update classes

| Class | Condition |
| --- | --- |
| `no_monitored_change` | No monitored field differs |
| `metadata_only` | Only `last_modified` differs |
| `content_updated` | At least one other monitored field differs |

A raw hash difference MAY accompany any class. `no_monitored_change` is scoped
to §4.2 and MUST NOT be shortened to a claim that the complete raw CVE is
unchanged.

### 9.3 Field policy

| Changed field | Policy | Required interpretation |
| --- | --- | --- |
| `last_modified` | `record_only` | Preserve metadata and provenance; never the sole reason for a content-update review |
| `vulnerability_status` | `analyst_review` | Review every status transition; do not infer item applicability from status alone |
| `cvss` | `analyst_review` | Review added, removed, or changed metrics; never convert CVSS directly into TARA risk |
| `cisa` | `analyst_review` | Review all additions, removals, and edits; removal is not proof of no exploitation |
| `descriptions` | `analyst_review` | Review changes in every language; do not assume edits are merely editorial |
| `configurations` | `analyst_review` | Review the changed rules and current applicability; a textual diff alone does not establish impact |

The policy is deliberately conservative. In particular, transitions to
`Rejected` require reconciliation of every reference anywhere; the CVE MUST NOT
silently disappear and the item MUST NOT automatically become unaffected.

An `analyst_review` policy identifies review-eligible content; §10 determines
the final decision. It does not independently override `UNKNOWN` precedence or
create an extra review for a supported `NOT_APPLICABLE` result with no reference
anywhere.

## 10. Maintenance-decision mapping

Update evidence extends the existing configuration-based decision mapping. A
**rejection transition** means previous `vulnStatus` is not `Rejected` and
current `vulnStatus` is `Rejected`. Leaving `Rejected` and remaining `Rejected`
are not rejection transitions. The first matching row in this ordered table
wins; `Not the row above` makes every row exhaustive for its stated reference
and applicability conditions:

| Reference state | Current status/content | Current applicability | Update class | Decision |
| --- | --- | --- | --- | --- |
| Reference anywhere | Rejection transition | Any | `content_updated` | `review_required` |
| Any reference state | Not the row above | `UNKNOWN` | Any | `unresolved` |
| Reference anywhere | Not the row above | `NOT_APPLICABLE` | Any | `review_required` for TARA/source conflict |
| On-target reference | Not the row above | `APPLICABLE` | `content_updated` | `review_required` for changed content |
| On-target reference | Not the row above | `APPLICABLE` | `metadata_only` or `no_monitored_change` | `no_review` with update evidence when a pair was compared |
| No on-target reference | Not the row above | `APPLICABLE` | Any | `review_required` under the existing new/off-target CVE rule |
| No reference anywhere | Not the row above | `NOT_APPLICABLE` | Any | `no_review` with negative applicability and any update evidence |

Additional invariants:

- Current `UNKNOWN` applicability MUST NOT become `no_review` because an update
  is metadata-only, and MUST NOT become `review_required` merely because any
  monitored field, including `vulnerability_status`, changed. It remains
  `unresolved`, with all update evidence retained, except for the explicit
  transition-to-`Rejected` row with reference anywhere.
- A content update MUST NOT suppress an existing applicability conflict.
- A metadata-only or no-change result MUST NOT suppress review required by a new
  CVE, an off-target reference, or a current negative-applicability conflict.
- For a currently applicable CVE with an on-target reference, any
  `analyst_review` field changes the previous suppression result to
  `review_required`.
- An off-target reference counts as reference anywhere for
  `NOT_APPLICABLE`/rejection conflicts but never supplies `APPLICABLE`
  suppression.
- For a CVE with no reference anywhere, existing applicability rules control
  the decision; update evidence does not create an extra review for a supported
  `NOT_APPLICABLE` result.
- Inputs without `cve_update` retain their existing behavior. Absence of a
  previous snapshot is not `no_monitored_change`.
- No row automatically rewrites the TARA, removes a rejected reference, creates
  or deletes attack steps, recalculates risk, or asserts exploit feasibility.

- The enrichment specification's `kev_added` trigger is additive and cannot
  override the Rejected, `UNKNOWN`, or negative-conflict rows above.

## 11. Change-document and evidence contract

### 11.1 Additive normalized change field

The diff operation emits the current normalized vulnerability change with one
additional top-level `cve_update` object. Existing `change_id`, `type`, `cve_id`,
`configurations`, `source`, `source_url`, `summary`, `published`,
`last_modified`, `vulnerability_status`, CISA, and current `source_snapshot`
fields retain their meanings.

`cve_update` is valid only on an NVD `vulnerability` change using the
configuration representation. Mixing it with legacy applicability fields is an
`InputError`.

In a diff-emitted change, top-level `cisa` is REQUIRED exactly when the current
CISA view in §7.3 is non-null, and its value MUST equal that complete four-key
view. This includes records with only `cisaActionDue`, `cisaRequiredAction`, or
`cisaVulnerabilityName`. The diff entry point MUST augment the shared adapter's
output when its `cisaExploitAdd`-only emission rule would omit such a value.
The existing general `nvd_to_changes` behavior remains unchanged for other
callers.

```json
{
  "schema_version": "1.0",
  "change_class": "content_updated",
  "raw_snapshots_differ": true,
  "changed_fields": ["last_modified", "vulnerability_status"],
  "changes": [
    {
      "field": "last_modified",
      "operation": "modified",
      "before": "2026-01-01T00:00:00.000",
      "after": "2026-02-01T00:00:00.000",
      "policy": "record_only"
    },
    {
      "field": "vulnerability_status",
      "operation": "modified",
      "before": "Awaiting Analysis",
      "after": "Analyzed",
      "policy": "analyst_review"
    }
  ],
  "previous_source_snapshot": {
    "snapshot_id": "history/CVE-2026-0001.json",
    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "api_timestamp": "2026-01-02T00:00:00.000",
    "api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001"
  },
  "current_source_snapshot": {
    "snapshot_id": "current/CVE-2026-0001.json",
    "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "api_timestamp": "2026-02-02T00:00:00.000",
    "api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001"
  }
}
```

`raw_snapshots_differ` is true exactly when the lowercase-normalized previous
and current raw SHA-256 values differ. Evidence retains the original hash
spelling; hexadecimal letter case alone does not make the raw snapshots differ.
This value is computed, never selected by the implementation or inferred from
the `change_class` value.

`cve_update` contains exactly the keys shown. `changed_fields` and `changes`
use the fixed order in §9.1. Every `changes[]` entry contains exactly its shown
keys. Both `previous_source_snapshot` and `current_source_snapshot` MUST contain
exactly the four output keys defined in §6.1; every value MUST be a nonempty
string, and every `sha256` MUST contain exactly 64 hexadecimal characters.
`current_source_snapshot` MUST equal the change's top-level `source_snapshot`;
a mismatch is an `InputError`.

Every before/after value MUST be derived directly from its respective raw `cve`
record at the diff boundary. Whenever a difference entry exists, these
current-facing equalities are also REQUIRED and are validated again when the
normalized change is consumed:

| Difference field | Required consistency with the current normalized change |
| --- | --- |
| `last_modified` | `after == change.last_modified` |
| `vulnerability_status` | `after == change.vulnerability_status` |
| `cisa` | `after` equals the current CISA view; top-level `cisa` is present and equal when `after` is non-null, and absent when `after` is null |
| `configurations` | `after == change.configurations` using the source_configuration_view, including indices, original UUID case, and absent-key shapes |

The current general adapter has no top-level CVSS or all-language descriptions
contract, so those two `after` values are checked against the current raw record
by the diff entry point rather than compared with invented top-level fields.

For `no_monitored_change`, `changed_fields` and `changes` are empty;
`raw_snapshots_differ` is still determined by the hashes and therefore can be
true or false. For `metadata_only`, the only entry is `last_modified`. For
`content_updated`, at least one entry has policy `analyst_review`. For either
`metadata_only` or `content_updated`, `raw_snapshots_differ` MUST be `true`;
the equal-hash consistency error in §12 makes this invariant enforceable.

The closed `cve_update` validator MUST also enforce all of the following:

- `schema_version` is exactly the string `"1.0"`; `change_class` is one of the
  three declared enum values; `raw_snapshots_differ` is boolean;
  `changed_fields` and `changes` are arrays.
- `changed_fields` and the sequence of `changes[].field` have exactly the same
  members in exactly the same order, with no duplicate, missing, or extra
  field. Their order is the canonical order in §9.1. No difference entry is
  allowed for an unchanged field.
- Every entry has the exact field, operation, before/after shape, and policy in
  this matrix:

| Field | Allowed operations | Required before/after shape | Policy |
| --- | --- | --- | --- |
| `last_modified` | `modified` only | Nonempty strings | `record_only` |
| `vulnerability_status` | `added`, `removed`, `modified` | String or `null` | `analyst_review` |
| `cvss` | `added`, `removed`, `modified` | `null`, or exactly four array-valued keys `v40`/`v31`/`v30`/`v2`, with only object entries and at least one nonempty array | `analyst_review` |
| `cisa` | `added`, `removed`, `modified` | `null`, or exactly four keys with string/null values and at least one non-null value | `analyst_review` |
| `descriptions` | `modified` only | Array of exactly `lang`/`value` objects with string values | `analyst_review` |
| `configurations` | `modified` only | Valid source_configuration_view trees | `analyst_review` |

Every non-null CVSS before/after value MUST contain at least one metric object
across its four arrays. An object whose four arrays are all empty is invalid,
not an alternative representation of the `null` CVSS view.

- `added` requires `before == null` and `after != null`; `removed` requires the
  reverse. For `modified`, before and after MUST differ under the equivalence
  rules in §8. For configurations, a source-only difference in indices, array
  order, absent-versus-null version bounds, or UUID hexadecimal case is not a
  monitored modification when the equivalence_configuration_views are equal.
- The operation and policy are exactly those assigned by §8.5 and §9.3.
  `descriptions`, `configurations`, and `last_modified` cannot use
  `added`/`removed`; their source contracts do not use a nullable view.

The diff entry point validates these rules against the raw pair. Baseline and
evaluation consumers revalidate the complete closed matrix against the
normalized `cve_update`; they do not merely check that before/after keys exist.

### 11.2 Maintenance report evidence

A compared recommendation MUST add `evidence.cve_update` with the complete
`cve_update` object. Existing `evidence.source` continues to describe the
current snapshot; it MUST NOT be repurposed for the previous snapshot.

When monitored content directly causes or contributes to a `review_required`
decision, the rationale MUST identify the corresponding changed categories.
When a `review_required` or `unresolved` decision would be the same without
that content change, the rationale MUST instead identify the actual trigger: a
new/off-target applicable CVE, a reference conflict from `NOT_APPLICABLE` or
`Rejected`, or `UNKNOWN` applicability. In particular, `no_monitored_change`
and `metadata_only` MUST NOT be described as the cause of a conflict/new-CVE
review.

For `no_review`, the rationale MUST state the applicable non-review reason:
an on-target reference with no content-triggered review, or supported
`NOT_APPLICABLE` evidence with no reference anywhere. It need not name a review
trigger. Update class and changed fields MAY remain as evidence without being
presented as the reason for review. Update evidence remains present regardless
of the primary rationale.

The rationale MUST NOT claim that a CVSS change is an ISO/SAE 21434 risk delta,
that CISA removal proves no exploitation, that a description edit is
exploitable, or that a configuration diff alone proves a before/after
applicability transition.

The TARA review overlay carries the same complete recommendation and update
evidence. Removing `maintenance_review` still reconstructs the input TARA
exactly.

Model-facing compact views MAY omit large before/after values only when they
retain the CVE ID, `change_class`, changed fields, policies, both snapshot IDs and
hashes, final decision, and an explicit path to the complete authoritative JSON
report. Compaction MUST NOT silently drop a changed field or recommendation.

### 11.3 Evaluation evidence

The structural evidence metric MUST recognize valid update evidence in addition
to current source and applicability evidence. It MUST verify:

- both source snapshots satisfy the exact four-key/nonempty-string/SHA-256
  contract and current provenance equals top-level `source_snapshot`;
- `schema_version`, field membership/order/uniqueness, operations,
  before/after shapes and actual differences, policies, `change_class`, and raw
  hash relation satisfy the complete closed matrix in §11.1;
- every current-facing equality available in the normalized change, including
  the top-level CISA presence/value rule, follows §11.1;
- the rationale follows §11.2 for content-triggered review, independent
  review/conflict/UNKNOWN triggers, and each `no_review` case.

This remains a structural proxy, not independent analyst validation of whether
the source change matters semantically.

## 12. Errors and limits

The following are `InputError`s:

- Unreadable, malformed, non-object, or structurally invalid NVD JSON required
  by this specification.
- A missing/non-array `vulnerabilities`, a zero- or multi-element array, a
  non-object vulnerability element, a missing/non-object `cve`, an invalid CVE
  ID under §6.2, or a normalized pair-ID mismatch.
- Missing, duplicate, ambiguous, malformed, or SHA-256-mismatched manifest
  provenance; an invalid manifest root/record; or a present manifest
  `cve_id`/`last_modified` that disagrees with the raw CVE record.
- Missing, empty, or non-string `lastModified`; non-string `vulnStatus` when
  present.
- A non-object `metrics`, a present CVSS array that is not an array, or a
  non-object CVSS entry. CVSS inner fields still require schema validation in
  the separate schema workflow; comparison MUST NOT stringify malformed values.
- Non-string CISA values, including explicit `null`, when a CISA field is
  present.
- A missing/non-array `descriptions`, a non-object entry, or a non-string
  `lang`/`value`.
- Any configuration error defined by the existing configuration specification,
  including invalid indices, operators, negation, rule identities, range types,
  and node `children`.
- A non-finite JSON number in either raw pair or a normalized change carrying
  `cve_update`, including NaN, infinities, and overflowed finite literals.
  Validation errors include the complete key/index path. Diff and maintenance
  JSON rendering MUST use `allow_nan=False`; serialization failures become
  `InputError`/nonzero results rather than non-standard JSON.
- Equal lowercase-normalized supplied SHA-256 values when any monitored view
  differs. The pure comparator MUST reject this inconsistent provenance instead
  of changing either hash or fabricating `raw_snapshots_differ`.
- A malformed `cve_update`, unknown keys, any violation of the closed validation
  matrix, an inconsistent `raw_snapshots_differ`, invalid or non-strict source
  snapshots, a required after/current mismatch, a missing or mismatched
  diff-emitted top-level `cisa`, or current provenance that differs from
  top-level `source_snapshot`.
- `cve_update` on a legacy applicability change, a change whose `source` is not
  exactly `"NVD"`, or a change whose `type` is not exactly `"vulnerability"`.
  Consumers MUST NOT ignore it as an unknown key.
- An output path that resolves to any previous/current input or manifest.
- A maintenance report and overlay requested as files with the same resolved
  path. This `InputError` MUST be detected before either output is written;
  last-writer-wins behavior is forbidden.

A string-valued malformed or unsupported CPE follows the existing applicability
rules and MAY produce `UNKNOWN`; it is not converted to an update-comparison
exception merely because it is compared.

The diff CLI validates both inputs, manifests, conversion, comparison, and
output-path collisions before writing; any such error produces no converted
output. The maintenance command validates all changes, including the closed
`cve_update` matrix, and any report/overlay path collision before evaluation or
output; those input/change/path-validation errors produce no report or TARA
overlay. Evaluation-input errors likewise produce no evaluation output.

The dual-output maintenance command remains non-atomic as a pair: a later
overlay-specific error MAY leave a complete report file. The overlay target
MUST instead be serialized completely to a temporary file in the target
directory and installed with `os.replace`. A new temporary file MUST be created
atomically with mode `0o666` and exclusive-create semantics so the process umask
applies; an existing target's mode MUST be preserved on replacement. On a
handled write/replace failure, the temporary file MUST be removed when possible;
the target path MUST remain absent or contain the previous complete overlay,
never a partial overlay. The report itself retains its existing non-atomic write
behavior. This update item does not make report-plus-overlay writing
transactional. Every successfully written file MUST contain complete serialized
JSON. A failed diff or maintenance single-output write MUST return a nonzero
status and MUST NOT print or otherwise report success. The single-output
contract does NOT guarantee absence of a partial file after such a write
failure.

Full official JSON Schema validation remains a separate workflow. Its absence
MUST NOT be used as a reason to silently accept wrong container types or to drop
monitored content.

## 13. Implementation interfaces and migration

### 13.1 Public diff entry point and CLI

The pure Python entry point is:

```python
diff_nvd_snapshots(
    previous_document,
    current_document,
    *,
    previous_provenance,
    current_provenance,
)
```

It returns one current normalized vulnerability change with `cve_update`. It
performs no file, network, TARA, architecture, applicability-evaluation, or
report-output operation. Both provenance inputs use exactly `snapshot_id`,
`sha256`, `api_timestamp`, and `source_url`, with the output mapping in §6.1;
`api_url` is not an accepted input key. All values are required nonempty
strings. The pure comparator MUST reject equal normalized hashes with different
monitored views as specified in §12; it MUST NOT repair caller provenance.

The CLI is:

```bash
tara-maintenance-nvd-diff \
  --previous experiments/datasets/nvd-updates/combined/previous.json \
  --previous-manifest experiments/datasets/nvd-updates/manifest.json \
  --current experiments/datasets/nvd-updates/combined/current.json \
  --current-manifest experiments/datasets/nvd-updates/manifest.json \
  --output output/nvd-update-changes.json
```

It verifies both raw inputs against their manifests, calls the pure comparator,
and writes a normal `{"changes": [change]}` document. The result is consumed by
the existing `tara-maintenance` command without a second decision engine.

`evaluate_changes` and `evaluate_dataset` retain their existing public
signatures. Existing NVD conversion and callers without `cve_update` are
unchanged. Incremental retrieval and automatic snapshot-pair discovery are not
hidden inside this CLI.

### 13.2 Internal boundaries

- `nvd.py` remains the shared configuration normalizer and current-change
  adapter, including the raw-shape validation it already owns. It is not
  responsible for validating every monitored metadata, metrics, description, or
  CISA field. There MUST NOT be a second configuration normalization
  implementation.
- A new update module owns pair identity validation, ASCII ID normalization,
  validation of the remaining monitored fields, raw monitored-field projection,
  equivalence, difference entries, update classification, equal-hash
  consistency, diff-only top-level CISA completion, and strict `cve_update`
  validation helpers. Its comparator is pure and deterministic.
- `configuration.py` remains unchanged as the sole three-valued applicability
  evaluator.
- `baseline.py` explicitly calls the update validator for every change carrying
  `cve_update` before legacy/configuration dispatch and before any
  recommendation is evaluated. It MUST reject `cve_update` on legacy,
  non-NVD, or non-vulnerability changes rather than ignoring an unknown key.
  It applies §10, preserves current applicability evidence, adds complete update
  evidence, and MUST NOT duplicate field-diff logic.
- `evaluate.py` applies §11.3 without treating update evidence as independent
  semantic validation.
- `review.py` continues to build only the review overlay. The maintenance CLI
  validates distinct resolved report/overlay targets before writing, then
  performs the same-directory temporary-write plus `os.replace` protocol in
  §12; a direct `tara_output.write_text(...)` to the final target is not
  compliant.
- Pi remains an explanatory client of the authoritative JSON. It does not infer
  updates from prose or maintain a separate snapshot history. Its compaction
  MUST add the update-specific before/after trimming and required-field
  retention in §11.2; configuration-rule trimming alone is insufficient.

### 13.3 Test data and compatibility

Add synthetic raw snapshot-pair fixtures under
`experiments/datasets/nvd-updates/`. Fixtures derived by editing a real snapshot
MUST be labeled synthetic/derived and MUST NOT replace the original real
snapshot or imply that the pair is actual NVD history.

Keep raw previous/current files, manifests, expected field differences, expected
policies, and expected final decisions. Use small focused pairs for each field
and at least one combined-change pair with nontrivial AND/OR/platform structure.

Existing synthetic, eight-real-NVD, shared BBW/OTA-ADAS, legacy-input, output,
and Pi tests MUST retain their behavior when `cve_update` is absent. Update
fixtures MUST NOT be used to claim independent real-world accuracy.

## 14. Acceptance-test matrix

An implementation is complete for this specification only when all following
consumer-visible tests pass through the raw adapter/diff entry point and, where
a decision is asserted, the public maintenance evaluator or real CLI.

### Snapshot identity and equivalence

1. Identical snapshots produce `no_monitored_change`, empty difference lists,
   and both provenance objects. Reformatting JSON or changing only an
   out-of-scope field with unchanged monitored fields has the same class, even
   when raw hashes differ.
2. A `lastModified`-only change produces `metadata_only` and one `record_only`
   entry with exact before/after strings.
3. Every non-`lastModified` monitored change is still detected when
   `lastModified` is identical in both snapshots.
4. Object-key order, CVSS array order, description order, and configuration,
   node, and CPE-rule order do not create differences. Duplicate multiplicity
   remains significant.
5. A `null` to non-null CVSS or CISA view produces `added`, and the reverse
   produces `removed`; adding or removing an entry inside a non-null view
   produces `modified`. Empty versus nonempty configuration arrays likewise
   produces `modified` rather than an absence marker.
6. Missing/non-array `vulnerabilities`, zero/multiple entries, non-object
   vulnerability elements, missing/non-object `cve`, and normalized pair-ID
   mismatches are rejected. Mixed ASCII-case IDs normalize successfully and are
   emitted uppercase; non-ASCII case variants and values failing the §6.2 regex
   are rejected. No case becomes a new-CVE, withdrawal, or no-change claim.
7. Equal snapshot files are valid and compared normally. Explicit pair order is
   retained; timestamps and manifest order do not swap previous and current.
   SHA-256 hexadecimal case alone leaves `raw_snapshots_differ` false.
8. Output field and difference order follows §9.1 regardless of raw object or
   manifest order.

### Field policies

9. Every `vulnStatus` transition produces `content_updated` and
   `analyst_review`, including enrichment-workflow transitions and transitions
   out of `Rejected`.
10. CVSS changes detect additions, removals, and edits to source, type, vector,
    score, severity, exploitability, impact, and version-specific auxiliary
    fields across v4.0, v3.1, v3.0, and v2. Primary and secondary entries are
    not collapsed, and SSVC-only changes are outside the class.
11. Each CISA field detects addition, removal, and modification. CISA removal
    retains before/after evidence and never becomes evidence that exploitation
    ceased.
12. English description addition, removal, and modification are detected without
    whitespace or Unicode normalization.
13. Non-English and multi-language description changes are detected. Reordering
    translations is not a change; adding or removing a duplicate entry is.
14. Configuration changes detect criteria, all four range bounds, vulnerable
    flag, match identity, configuration/node operators, negation, and
    vulnerable/platform-rule additions and removals.
15. Configuration source indices alone do not create changes under reordering.
    UUID hex case alone does not create a change, while a different UUID does.
    With an uppercase UUID and absent version-bound keys, an actual
    configuration change emits source_configuration_view evidence preserving
    that case and those absent keys; `after` equals top-level configurations.
    Null defaults, removed indices, and lowercase UUIDs appear only in the
    equivalence_configuration_view used for comparison.
16. A combined-change case records all six fields in canonical order, assigns
    `record_only` only to `last_modified`, and retains complete before/after
    evidence for every other field.

### Decisions and evidence

17. A currently applicable CVE with an on-target reference and status, CVSS,
    CISA, description, or configuration changes produces `review_required`,
    including a transition out of `Rejected`; the same applicable CVE with no
    monitored change or metadata-only change produces `no_review` and retains
    comparison evidence.
18. A transition to `Rejected` with reference anywhere produces
    `review_required`, including UNKNOWN and off-target references. Without any
    reference, that transition follows current applicability: `APPLICABLE`
    requires review, `NOT_APPLICABLE` produces `no_review`, and `UNKNOWN`
    produces `unresolved`. No reference is automatically deleted and no
    unaffected claim is made.
19. Current `UNKNOWN` applicability produces `unresolved` for every case except
    a transition to `Rejected` with reference anywhere. Update evidence and all
    review triggers, including status-only changes, remain visible.
20. A currently `NOT_APPLICABLE` CVE with reference anywhere, including an
    off-target reference, produces conflict review for every `change_class` value. With
    no reference anywhere, it remains `no_review`, including after content
    updates.
21. A currently applicable CVE with no on-target reference, whether it has no
    reference or only an off-target reference, remains `review_required` for
    every `change_class` value. Metadata-only or no-change evidence never suppresses
    that decision.
22. The report contains both strict source snapshots, exact hashes, ordered
    field differences, before/after values, policies, and a rationale consistent
    with §10 and §11.2. Content categories are named when they caused or
    contributed to review; conflict/no-change and new-CVE/no-change cases name
    the actual conflict, new/off-target, or UNKNOWN trigger. `no_review` cases
    instead name on-target/no-content-trigger suppression or supported negative
    applicability and are not required to name a nonexistent review trigger.
    The current source is not overwritten by previous-source evidence.
23. The evaluation metric accepts structurally valid update evidence and rejects
    every closed-matrix violation: wrong `schema_version`; duplicate, missing,
    extra, or reordered `changed_fields`/`changes[].field`; entries for unchanged
    fields; `modified` with equivalent before/after values; illegal
    added/removed operations; an all-empty CVSS object in any added, removed,
    or modified direction, including modified cases with one metric-bearing
    non-null side and one all-empty-object side in either order; other wrong
    before/after shapes or policies; malformed hashes or snapshot keys;
    inconsistent `change_class` or `raw_snapshots_differ`; every after/current
    mismatch in §11.1; incorrect top-level CISA presence/value; or a
    decision/rationale inconsistent with §10 and §11.2.
24. The reviewed-TARA overlay preserves complete update evidence and exact
    round-trip reconstruction. Pi compaction retains the CVE ID, `change_class`,
    every changed field and policy, final decision, both snapshot IDs/hashes,
    and the authoritative report path when detailed before/after content is
    omitted.

### Validation, determinism, and regressions

25. Wrong container/value types for metadata, metrics, CISA, descriptions, and
    configurations produce `InputError`, not stringification or silent omission.
    Malformed CPE strings continue through the existing `UNKNOWN` applicability
    path.
26. Missing/ambiguous/duplicate manifest matches, invalid roots/records,
    relative-path resolution errors, present manifest `cve_id`/`last_modified`
    mismatches, raw-hash mismatch, equal supplied hashes with different
    monitored views, malformed `cve_update`, current/top-level provenance
    disagreement, after/current inconsistency, an output path resolving to any
    previous/current input or manifest, and equal resolved report/overlay paths
    produce `InputError`. Diff and maintenance pre-output validation failures,
    including all path collisions, create no output files. Induced diff-output
    and maintenance-report write failures return nonzero and never report
    success; these single-output tests do not assert absence of a partial file.
    An induced overlay temporary-write or `os.replace` failure after a
    successful report write leaves the complete report, while the overlay target
    remains absent or contains its previous complete value, never a partial
    overlay. The report-plus-overlay pair remains non-atomic.
27. Repeated comparison and evaluation produce byte-identical JSON with no
    comparison timestamp or random ID. Input snapshots remain byte-identical.
28. All existing tests and offline synthetic/eight-record NVD experiments retain
    their results when `cve_update` is absent. A structurally valid `cve_update`
    on a configuration change with `source: "Other"`, on a `component_change`,
    or on a legacy applicability change produces `InputError` before evaluation;
    none is ignored as an unknown extension. No real CVE decision changes unless
    a test explicitly supplies a valid previous/current pair.

## 15. Implementation and documentation gates

Before the roadmap item can be marked implemented:

- Add an ADR for raw-record comparison, unordered-multiset equivalence,
  metadata-only policy, rejection handling, and the ordered decision mapping.
- Implement the pure comparator, manifest-verifying diff CLI, additive change
  validation, baseline mapping, evaluation evidence, overlay propagation, and Pi
  explanation/compaction behavior described above.
- Add focused synthetic/derived raw snapshot pairs and all 28 acceptance tests.
  Tests MUST exercise public consumer paths rather than only internal canonical
  helper functions.
- Include negative tests for every closed `cve_update` rule, including
  all-empty CVSS objects in added, removed, and both modified orders; explicit
  source/equivalence configuration representation tests; manifest
  `cve_id`/`last_modified` mismatch tests; wrong-context tests for
  `source: "Other"`, `component_change`, and legacy changes carrying an
  otherwise valid `cve_update`; diff output collisions with every input/manifest
  and same-path report/overlay preflight tests proving no output is written;
  induced diff/report single-output write failures proving nonzero status and
  no success claim; induced overlay temporary-write/replace failures proving no
  partial target; and the #24 CVE-ID/update-class compaction assertions.
- Run all Python and Node tests plus the existing offline synthetic and NVD
  experiments; run both Pi scenarios when Pi behavior changes.
- Update `README.md`, `experiments/README.md`, configuration/input contracts,
  `.pi` prompts and tool descriptions, `CHANGELOG.md`, and the iteration log
  with actual commands and observed results.
- Extend the coverage matrix for existing-CVE description/CVSS updates and add
  or extend rows for status, CISA, and configuration updates. Mark those rows
  covered only after all acceptance tests pass.
- Record separately whether any actual historical NVD pair was evaluated. Do not
  present derived fixtures as independent or historical validation.
- Preserve `unresolved` as a separate outcome and do not claim broad real-world
  validity from synthetic snapshot pairs alone.

Incremental NVD retrieval, automatic history discovery, independent analyst
labels, and additional field policies remain separate roadmap items.
