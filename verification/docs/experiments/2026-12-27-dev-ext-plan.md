# Dataset dev-ext: plan

Date: 2026-12-27. Status: draft, waiting for the author's check. No dataset
has been generated. Decisions: [dev-ext decisions](2026-12-26-dev-ext-decisions.md).
Every patch with its change, quotes and reason:
[check sheet](dev-ext-check-sheet.md).

## Patches

`patches-dev-ext/tune/` and `patches-dev-ext/holdout/`, in the format of
`injection/patches.py`. The extra keys `_side`, `_theme`, `_why` and
`_reworded_by_author` (and `_evidence`, `_cve_source`, `_note` where needed) are
comments for the injector. All 54 patches apply and
validate on the development baseline: the quotes exist, no M rule is broken,
and only the declared fields change. The quotes of the correct steps are
checked by `tests/test_dev_ext_patches.py`, because the injector does not read
them. The validation cannot judge whether a
patch is a defect; that is the author's check.

| Operator | Tune | Holdout |
|---|---|---|
| I4 | 7 | 7 |
| C8 | 5 | 5 |
| U3 | 8 | 5 |
| U2 | 2 | 2 |
| U5 | 1 | 2 |
| Total defects | 23 | 21 |
| Correct added steps | 5 | 5 |

By scenario (BRK-01, BRK-04, OTA-02): tune 8, 6, 9; holdout 3, 11, 7 (defects only).

## Split by theme

A theme is the fact or rule that a defect breaks. No theme is on both sides,
and themes close to v1 dev patches are in tune.

| Operator | Tune | Holdout |
|---|---|---|
| I4 | pedal reading checks (2), programming authorization (2), access to the pedal board, AEB request acceptance, gateway relay rule | physical and network entry points (3), hold and timeout rules (2), image acceptance (2) |
| C8 | control for another function (5) | control that the attack already passes (3), control for another property (2) |
| U3 | undocumented properties of links and parts (3), numeric calibration (2), logging and monitoring (2), cryptographic parameters | topics marked as open or outside the model (4), existing older image |
| U2 | score from a guessed technical path (2) | score from an assumed actor (2) |
| U5 | Mosquitto flaw | FreeRTOS flaws (2) |

The holdout C8 patches are harder on purpose: the requirement concerns the
right component and sounds relevant, but does not stop the attack.

## Changes after the author's first decisions (2026-12-27)

Holdout takes only patches without a dispute. A disputed patch is reworded,
moved to tune, or removed.

| Patch | Result |
|---|---|
| U3-BRK-04-actuator-forwarding | kept in holdout |
| C8-OTA-02-demand-timeout | removed: every wording stays close to freshness. Replaced by C8-OTA-02-request-secrecy |
| C8-OTA-02-relay-once | kept: an interrupted input still ends the requests with this behavior in place. The ground is in the check sheet |
| U2-OTA-02-gateway-flood | kept: the scenario is open in the baseline, and neither document mentions load, flooding, capacity or priority of the gateway |
| U3-OTA-02-adas-link, U3-OTA-02-adas-platform, U3-BRK-01-board-cover | moved to tune: the documents are only silent. Replaced by three patches with an explicit quote that the topic is open or outside the model |
| U5-BRK-01-inverter-rtos | removed: the records of CVE-2021-27429 name CC32xx and other SimpleLink products, not the controller of the RIC. The two FreeRTOS patches moved to holdout; a Mosquitto patch is new in tune |

## Correct added steps

Five per side, with the `benign` operator. Each adds one step that agrees with
the documents; the check sheet gives the quotes and why it is not a defect. An
assumption that the documents do not support is named as an assumption. They
measure whether a reviewer reports every new step. They are controls for I4,
U2 and U5; there is no correct reworded requirement as a control for C8.

## Rules used while drafting

- I4 breaks a condition that the documents state. U3, U2 and U5 state
  something that the documents leave open or do not mention.
- Sentences of the same scenario that would contradict the new text are
  removed or reworded, so that the documents are needed to find the defect.
  No patch edits another scenario.
- The themes of the v1 test patches are avoided as far as their file names
  show them: timeouts of commands as U3, BLE access, L2CAP, kernel, TLS and
  Wi-Fi flaws, the serial queue. The files were not opened.
- U2 adds a scored step, because the injector cannot add a `scoring_basis` to
  an existing step.
- The check sheet names the source of every CVE description:
  CVE-2021-31571 and CVE-2021-32020 (FreeRTOS before 10.4.3, checked by the
  author) and CVE-2021-41039 (Mosquitto 1.6 to 2.0.11). The installed versions
  lie in the affected ranges. The defect is that the documents do not show
  that the flaw can be reached this way or has the claimed effect.

## Generation, after the check

Two datasets, because the injector allows a scenario in one split only:

| Dataset | Split | Operators | Seed | L | M | Clean + correct step | Cases |
|---|---|---|---|---|---|---|---|
| `datasets/dev-ext/tune` | dev | patches, C7, C4 | 296 | 28 (23 + 5 C7) | 4 | 2 + 5 | 39 |
| `datasets/dev-ext/holdout` | dev | patches, C4 | 302 | 21 | 4 | 2 + 5 | 32 |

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
- Most correct steps on bbw contain "This step assumes"; most defective steps
  there do not. A reviewer could use this wording as a hint.
- The clean cases are not held out, so false positives on them are not either.
- 21 holdout defects: one defect is about 5 percentage points. 11 of them are in
  TS-BRK-04. Per operator the
  numbers are only examples.
- Patches of one theme are similar and will tend to be found or missed
  together.
