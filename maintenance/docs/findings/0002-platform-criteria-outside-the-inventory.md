# Finding 0002: criteria outside the inventory, and why platform rules are not enough

Status: Platform part decided; vulnerable-product part open

Date: 2026-12-13

## Decision taken

The item definition is treated as authoritative for **platform** criteria. A rule
with `vulnerable: false` whose product is absent from the inventory evaluates to
`FALSE` in both inventory modes: an item that does not list the platform does not
run on it. The configuration specification's rule 4 was revised accordingly.

## Why this does not resolve the abstentions

Set B still abstains on eight records with the reference at `no_review`. Their
shape, for example CVE-2019-8922:

```
configuration 1 (AND):  bluez:*            vulnerable=true   -> FALSE (range)
                        linux:kern          vulnerable=false  -> UNKNOWN before, FALSE now
configuration 2:        debian:debian_linux:10.0  vulnerable=true  -> UNKNOWN
```

Configurations are alternatives. Configuration 1 is now definitively false, but
configuration 2 names a *vulnerable product* that the inventory does not contain;
under open-inventory semantics its absence is unknown, so the aggregate stays
`UNKNOWN` and the record is reported as undecidable.

Treating absence as "not used" for vulnerable products would turn these eight
into `no_review`, but it also means a CVE for any component the inventory omits
is dismissed silently. That is the failure mode this subproject exists to avoid.

## Options

1. **Declare the inventory complete** and run in `closed` mode. This is the
   sanctioned mechanism and needs no semantic change. It requires the architecture
   to declare `complete_for_item` and `product_aliases_resolved`; the current
   reference item definition declares neither, so the generation track would have
   to add them.
2. **Make absence negative in open mode for vulnerable products as well.** This
   collapses the open/closed distinction and changes the default safety posture.
   It requires a specification revision, updated acceptance tests, and a clear
   statement in the report that the inventory is assumed complete.
3. **Keep open-inventory semantics** and report the eight abstentions as a known
   limitation with their cause.

## Status of the code

The platform-rule change is implemented and tested. On Set B it changed no
decision, because every abstaining record also carries a vulnerable criterion for
an absent product. The choice between the three options is deliberately left open.
