# Dataset dev-ext: plan

Date: 2026-12-27. Status: every text checked by the author; the patches are
**frozen** on 2026-12-27 and both datasets are generated (see "Result"). Decisions: [dev-ext decisions](2026-12-26-dev-ext-decisions.md).
Every patch with its change, quotes and reason:
[check sheet](dev-ext-check-sheet.md).

## Patches

`patches-dev-ext/tune/` and `patches-dev-ext/holdout/`, in the format of
`injection/patches.py`. The extra keys `_side`, `_theme`, `_why` and
`_reworded_by_author` (and `_reworded_by`, `_evidence`, `_cve_source`, `_note` where needed) are
comments for the injector. All 54 patches apply and
validate on the development baseline: the quotes exist, no M rule is broken,
and only the declared fields change. The quotes of the correct steps are
checked by `tests/test_dev_ext_patches.py`, because the injector does not read
them. The validation cannot judge whether a
patch is a defect; that is the author's check.

| Operator | Tune | Holdout |
|---|---|---|
| I4 | 7 | 7 |
| C8 | 6 | 4 |
| U3 | 9 | 4 |
| U2 | 2 | 2 |
| U5 | 1 | 2 |
| Total defects | 25 | 19 |
| Correct added steps | 5 | 5 |

By scenario (BRK-01, BRK-04, OTA-02): tune 9, 6, 10; holdout 2, 11, 6 (defects only).

## Split by theme

A theme is the fact or rule that a defect breaks. No theme is on both sides,
and themes close to v1 dev patches are in tune.

| Operator | Tune | Holdout |
|---|---|---|
| I4 | pedal reading checks (2), programming authorization (2), access to the pedal board, AEB request acceptance, gateway relay rule | physical and network entry points (3), hold and timeout rules (2), image acceptance (2) |
| C8 | control for another function (5), gateway relay rule | control that the attack already passes (2), control for another property (2) |
| U3 | undocumented properties of links and parts (3), numeric calibration (2), logging and monitoring (2), cryptographic parameters, braking paths outside the scope | topics marked as open or outside the model (3), existing older image |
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
| C8-OTA-02-relay-once | kept, then moved to tune at the check |
| U2-OTA-02-gateway-flood | kept: the scenario is open in the baseline, and neither document mentions load, flooding, capacity or priority of the gateway |
| U3-OTA-02-adas-link, U3-OTA-02-adas-platform, U3-BRK-01-board-cover | moved to tune: the documents are only silent. Replaced by three patches with an explicit quote that the topic is open or outside the model |
| U5-BRK-01-inverter-rtos | removed: the records of CVE-2021-27429 name CC32xx and other SimpleLink products, not the controller of the RIC. The two FreeRTOS patches moved to holdout; a Mosquitto patch is new in tune |

## Changes after the author's check (2026-12-27)

- **Unmarked attacker abilities.** I4-OTA-02-gateway-repeat,
  I4-OTA-02-unlimited-hold and I4-BRK-01-invalid-frame-flood stated an
  attacker or a device as a fact, which is a second, unsupported defect. They
  now name it as an assumption without documented access. A check of all
  patches found the same problem in I4-BRK-04-default-session,
  -routine-authorization, -partial-image, -contactless-port and
  -other-platform, and an incomplete assumption in I4-OTA-02-malformed-request,
  -cellular-shell, -cloud-diagnostics and U5-OTA-02-freertos-heap. All were
  changed the same way. In U2 the invented actor is the defect itself.
- Baseline sentences that fit such an assumption are no longer deleted
  (I4-BRK-01-invalid-frame-flood, I4-OTA-02-malformed-request,
  U5-OTA-02-freertos-heap).
- **U5.** The labeled sentence now claims a way to reach the flaw or an
  effect, not that the version is affected.
- **U2 on TS-BRK-04.** "The motor-current-limit service is not part of the
  score." stays: the service is in both documents and in the baseline TARA.
- **C8-OTA-02-relay-once** is in tune under the theme "gateway relay rule",
  which already was on that side. As a kind of mistake (the requirement
  repeats what the item does) it is close to two C8 patches in holdout.
- **Wording of assumptions.** Share of new or rewritten steps (I4, U2, U5 and
  correct steps) with an assumption sentence:

| | Correct steps | Defective steps | Defective among steps with an assumption |
|---|---|---|---|
| Tune | 3 of 5 | 7 of 10 | 7 of 10 |
| Holdout | 5 of 5 | 11 of 11 | 11 of 16 |

  The two fixed phrases ("Actor assumption for this branch", "This step
  assumes") alone:

| | Correct steps | Defective steps |
|---|---|---|
| Tune | 3 of 5 | 7 of 10 |
| Holdout | 2 of 5 | 5 of 11 |

  An assumption sentence does not point to either kind of step. For this, each
  U2 patch also got an assumption in `technical_detail` that leaves the
  invented ground in `scoring_basis` as it is. The assumptions of the correct
  steps are needed and stay: without them the steps would contain an
  unsupported claim.

- **Rewording in holdout.** Claude, not the author, reworded 13 holdout
  patches to remove template-like wording: the 5 correct steps,
  C8-BRK-04-signature-check, I4-OTA-02-cellular-shell,
  I4-BRK-04-partial-image, I4-BRK-04-contactless-port,
  I4-BRK-04-other-platform, I4-OTA-02-unlimited-hold, U3-BRK-04-motor-driver
  and U2-OTA-02-gateway-flood. Only new or replaced sentences changed, not their
  meaning. Two of the correct steps keep one of the two usual assumption
  phrases, because 5 defective steps in holdout keep them too.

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

## Generation

Two datasets, because the injector allows a scenario in one split only:

| Dataset | Split | Operators | Seed | L | M | Clean + correct step | Cases |
|---|---|---|---|---|---|---|---|
| `datasets/dev-ext/tune` | dev | patches, C7, C4 | 296 | 30 (25 + 5 C7) | 4 | 2 + 5 | 41 |
| `datasets/dev-ext/holdout` | dev | patches, C4 | 302 | 19 | 4 | 2 + 5 | 30 |

- The numbers come from a trial run outside the repository, without a quota:
  a quota would drop patches that share an operator and a field.
- No case occurs in v1 or on both sides, by case ID (a hash of the content),
  except the two clean cases. These are the unchanged baseline TARAs and
  therefore the same in v1 dev, tune and holdout.
- The patches are frozen before generation. The manifest records the SHA-256
  of each.

## Result

Generated on 2026-12-27 from commit `726a270` (clean), with the numbers of the
table above and no rejected case. A second generation gave identical files.

| Dataset | SHA-256 of `manifest.json` |
|---|---|
| tune | `548e98cefd199d97d519a249c1feba498f4b614cc101a49a5cde85c435a67970` |
| holdout | `ea817558501697a5c77dd0a233618ea5d015b591c7726083192cf9cc89b33551` |

`tests/test_dev_ext_patches.py` pins both, the patches and the
configurations. No reviewer has run on either dataset.

## Limits

- **Claude wrote the holdout patches and will also write the checker
  prompts.** The rule that prompts are tuned only on tune and v1 dev covers
  results, not this knowledge. Prompt changes must therefore cite a tune or v1
  dev case.
- The M-tier cases are only C4 on bbw (4 per side). M recall is measured on
  v1 dev.

- **No text was written by a person.** A model (Claude) wrote the text of all
  patches and also reworded 13 of the holdout patches, to remove hints from
  template-like wording. One person checked them. The review models are of
  another family.
- The dev scenarios have 4 leaf steps and 4 requirements, so patches share
  objects. An added step always has the next free ID.
- The clean cases are not held out, so false positives on them are not either.
- **Holdout tests unseen defects, not unseen kinds of defects.** The split is
  by the fact or rule that a defect breaks. The kind of mistake can be on both
  sides: C8-OTA-02-relay-once (tune) repeats what the item already does, like
  C8-BRK-04-signature-check and C8-BRK-01-frame-checksum (holdout);
  U3-BRK-01-independent-path (tune) concerns a topic outside the scope, like
  three U3 patches in holdout.
- 19 holdout defects: one defect is about 5 percentage points. 11 of them are in
  TS-BRK-04. Per operator the
  numbers are only examples.
- Patches of one theme are similar and will tend to be found or missed
  together.
