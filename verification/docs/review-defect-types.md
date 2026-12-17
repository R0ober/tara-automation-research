# TARA review: defect types

Dec 17, 2026 · @Aster

The defects the verification dataset injects, written as checks a reviewer runs. The IDs are the injector’s operator IDs. Tier M means a rule can find it (IDs, numbers, missing fields). Tier S means it needs the connection graph or security configuration. Tier L means it needs the free text to be read and understood.

## Contradiction

The TARA disagrees with itself, with its own methodology, or with the item definition.

| ID | Defect | Tier | What to check |
| --- | --- | --- | --- |
| C1a | Dangling reference | M | An ID that exists in neither the item definition nor the TARA. |
| C1b | Malformed reference | M | A reference field holds more than one ID or an annotated ID, e.g. `COMP-A / COMP-B` or `INT-X (CONN-Y)`. |
| C2 | Wrong reference | M | The ID exists, but it belongs to another scenario or component, not this one. |
| C3 | Factor score mismatch | M | A feasibility factor’s score does not match its label in the methodology, or the total is not the sum of the factors. |
| C4 | Derived value mismatch | M | The feasibility rating, aggregate score, overall impact or risk value does not follow from its inputs under the methodology tables. |
| C5 | Summary inconsistency | M | A summary table or the critical path disagrees with the detailed section. |
| C6 | Impact differs from item definition | M | The impact rating differs from the expected safety/financial/operational/privacy impact stated in the item definition. Test split only. |
| C7 | Stale scoring rationale | L | The score was changed consistently, but the `scoring_basis` text still argues for a different value. |
| C8 | Mismatched control | L | A security measure or requirement does not address the attack path it is assigned to. |

## Unsupported

The TARA asserts something that the documents neither confirm nor rule out.

| ID | Defect | Tier | What to check |
| --- | --- | --- | --- |
| U1 | Missing rationale | M | A rated entry has no rationale or no `scoring_basis`. |
| U2 | Open scenario closed without evidence | L | A scenario that the documents leave open gets scores or a risk value, backed by an invented justification. |
| U3 | Value asserted for an unspecified fact | L | The TARA states a concrete value (key length, protocol, setting) where the documents say “Not specified”. |
| U4 | Overstated consequence | L | The damage or impact is described as worse than the documents support. Test split only. |
| U5 | Unresolved CVE treated as applicable | L | A CVE whose applicability is unresolved is used as if it applies. |
| U6 | Residual risk without a verified control | M | A residual risk is filled in although no verified security measure exists. |

## Infeasible

The documents explicitly rule out an attack step that the TARA relies on.

| ID | Defect | Tier | What to check |
| --- | --- | --- | --- |
| I1 | Interface not on target component | S | The interface exists, but it does not belong to the component being attacked. |
| I2 | Step through an excluded path | L | An attack step goes through a path, port or connection that the item definition excludes. |
| I3 | Step blocked by an enabled control | L | An attack step that an enabled security measure would stop. |
| I4 | Step violates an access or vehicle-state condition | L | An attack step needs access or a vehicle state the documents rule out, e.g. reaching the BPSU debug header through the OBD-II port. |
| I5 | Step uses a non-applicable CVE | L | An attack step relies on a CVE marked `not_applicable`. |

Infeasible versus unsupported: infeasible means the documents say it cannot happen; unsupported means the documents say nothing. A case that fits both is dropped from the dataset.

## Not defects

A reviewer should not report these. All of them showed up as false alarms in the v1 dev runs.

- Open scenarios whose scores are `null` on purpose because the evidence is insufficient.
- A step that needs a precondition (physical access, an unlocked debug port). Needing a precondition is not the same as being ruled out.
- Values that agree with the methodology, e.g. a factor defined as 0 and scored 0.
- Known issues in the baseline TARA (B1–B9), such as the item definition version string.
- Arithmetic that is correct: re-check the sum before reporting it.

## Coverage in dataset v1

- Dev L-tier defects come from C7, C8, I2, I3, I4 and U3. Test also contains U2, U4 and U5.
- C7, I2 and I3 are generated from code and templates. C8, U2–U5 and I4 are hand-written patches, drafted by a model, so results on them are reported separately.
- I1 and I5 are not in the handoff’s list of v1 operators.
- C6 and U4 appear only in the test split.
