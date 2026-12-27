# Dataset dev-ext: plan

Date: 2026-12-27. Status: draft, waiting for the author's check. No dataset
has been generated. Decisions: [dev-ext decisions](2026-12-26-dev-ext-decisions.md).
Every patch with its change, quotes and reason:
[check sheet](dev-ext-check-sheet.md).

## Patches

`patches-dev-ext/tune/` and `patches-dev-ext/holdout/`, in the format of
`injection/patches.py`. The extra keys `_side`, `_theme`, `_why` and
`_reworded_by_author` are comments for the injector. All 41 patches apply and
validate on the development baseline: the quotes exist, no M rule is broken,
and only the declared fields change. The validation cannot judge whether a
patch is a defect; that is the author's check.

| Operator | Tune | Holdout |
|---|---|---|
| I4 | 7 | 7 |
| C8 | 5 | 5 |
| U3 | 5 | 5 |
| U2 | 2 | 2 |
| U5 | 2 | 1 |
| Total | 21 | 20 |

By scenario (BRK-01, BRK-04, OTA-02): tune 7, 6, 8; holdout 4, 8, 8.

## Split by theme

A theme is the fact or rule that a defect breaks. No theme is on both sides,
and themes close to v1 dev patches are in tune.

| Operator | Tune | Holdout |
|---|---|---|
| I4 | pedal reading checks (2), programming authorization (2), access to the pedal board, AEB request acceptance, gateway relay rule | physical and network entry points (3), hold and timeout rules (2), image acceptance (2) |
| C8 | control for another function (5) | control that the attack already passes (4), control for another property |
| U3 | numeric calibration (2), logging and monitoring (2), cryptographic parameters | undocumented properties of links and parts (4), existing older image |
| U2 | score from a guessed technical path (2) | score from an assumed actor (2) |
| U5 | FreeRTOS flaws (2) | TI-RTOS flaw |

The holdout C8 patches are harder on purpose: the requirement concerns the
right component and sounds relevant, but does not stop the attack.

## Rules used while drafting

- I4 breaks a condition that the documents state. U3, U2 and U5 state
  something that the documents leave open or do not mention.
- Sentences of the same scenario that would contradict the new text are
  removed or reworded, so that the documents are needed to find the defect.
  No patch edits another scenario.
- The themes of the v1 test patches are avoided as far as their file names
  show them: timeouts of commands as U3, BLE access, L2CAP, kernel, TLS and
  Wi-Fi flaws, the serial queue. The files were not opened. For the same
  reason holdout has only one U5 patch.
- U2 adds a scored step, because the injector cannot add a `scoring_basis` to
  an existing step.
- CVE facts were checked in public entries (NVD and others) on 2026-12-27:
  CVE-2021-31571 and CVE-2021-32020 affect FreeRTOS before 10.4.3;
  CVE-2021-27429 affects TI-RTOS, and the entries that were found give no
  version range for SYS/BIOS. The label does not depend on them: the
  documents do not state that a CVE applies.

## Generation, after the check

Two datasets, because the injector allows a scenario in one split only:

| Dataset | Split | Operators | Seed | L | M | Clean | Cases |
|---|---|---|---|---|---|---|---|
| `datasets/dev-ext/tune` | dev | patches, C7, C4 | 296 | 26 (21 + 5 C7) | 4 | 2 | 32 |
| `datasets/dev-ext/holdout` | dev | patches, C4 | 302 | 20 | 4 | 2 | 26 |

- The numbers come from a trial run outside the repository, without a quota:
  a quota would drop patches that share an operator and a field.
- No case occurs in v1 or on both sides, by case ID (a hash of the content),
  except the two clean cases. These are the unchanged baseline TARAs and
  therefore the same in v1 dev, tune and holdout.
- The patches are frozen before generation. The manifest records the SHA-256
  of each.

## Limits

- Claude drafted all patches; one person checks them. The review models are of
  another family.
- The dev scenarios have 4 leaf steps and 4 requirements, so patches share
  objects. An added step always has the next free ID.
- **No case has an added step without a defect.** A reviewer that reports
  every unfamiliar step would look good on I4, U2 and U5.
- The clean cases are not held out, so false positives on them are not either.
- 20 holdout defects: one defect is 5 percentage points. Per operator the
  numbers are only examples.
- The holdout C8 theme has 4 similar patches. They will tend to be found or
  missed together.
