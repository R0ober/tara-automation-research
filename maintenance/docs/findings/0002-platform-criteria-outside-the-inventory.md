# Finding 0002: absence from the inventory is a per-category claim

Status: Model defined; declaration pending on the shared artifact

Date: 2026-12-13

## Symptom

Eight records in Set B are reported `undecidable` where the reference says
`no_review`. Example, CVE-2019-8922:

```
configuration 1 (AND):  bluez:*                  vulnerable=true   -> FALSE (range excluded)
                        linux:linux_kernel       vulnerable=false  -> platform, absent
configuration 2:        debian:debian_linux:10.0 vulnerable=true   -> absent product
```

Configurations are alternatives. Configuration 1 is definitively false, but
configuration 2 names a product the inventory does not contain, so the aggregate
stays `UNKNOWN`.

## Root cause

The tool compressed "how much does the artifact know?" into one global switch
(`inventory_mode`), and that switch then decided what absence means. But
knowledge is not global:

| Category | Artifact states it? | Absence means |
| --- | --- | --- |
| Operating system (`part=o`) | yes, per component | not our platform |
| Listed third-party libraries (`part=a`) | yes, for the listed entries | not used |
| Unlisted / transitive libraries (`part=a`) | no | unknown |
| Hardware (`part=h`) | partially | unknown |

`debian:10.0` and an unlisted library both hit the same "absent" branch, so any
single policy is wrong for one of them. An earlier intermediate fix keyed on the
rule kind (`vulnerable: false`) and was equally a heuristic; it changed no
decision in Set B because every abstaining record carries a *vulnerable* product
for an absent distribution.

## Decision

Completeness is declared by the artifact and consumed per rule:

```json
"item_definition": {
  "software_inventory": {
    "authoritative_parts": ["o"]
  }
}
```

- Absence of a rule whose CPE part is declared authoritative is `FALSE`.
- Absence in any other part remains `UNKNOWN`.
- A validated closed inventory declares every part authoritative and keeps its
  existing requirements.
- Without the field, nothing is authoritative and behaviour is unchanged.

Open inventory and closed inventory are no longer two policies; they are the two
ends of one declaration. The specification's rule 4 was rewritten accordingly.

## What this does not resolve

A record scoped only to a distribution can still describe a defect that is also
present in the upstream library we ship. The authority declaration answers "is
this our platform", not "does the vulnerability class apply to our build". That
question remains `UNKNOWN` unless an upstream-scoped record exists, and it is
reported as such rather than guessed.

## Declaration ownership

`authoritative_parts` belongs in the shared reference item definition and should
be added by the generation track. Until it is, the evaluation uses a derived copy
of the artifact that adds the declaration, disclosed in the dataset manifest.
