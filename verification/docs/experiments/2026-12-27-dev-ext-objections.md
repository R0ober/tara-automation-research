# dev-ext: objections to the patches

Date: 2026-12-27. Written by Claude against its own patches, as decided in
[dev-ext decisions](2026-12-26-dev-ext-decisions.md), point 4. Covers the 35
defects and 10 correct steps that passed the author's check. No review model
was run on any patch. The author ruled on 2026-12-27; see the last section.

Strength: **medium** means that a careful reader could side with the
objection; weak means that the documents answer it.

## Needs a ruling

| Patch | Side | Objection | Suggestion |
|---|---|---|---|
| C8-BRK-04-image-readout | holdout | The scenario lacks an available older signed image. Preventing the read-out of firmware takes away one source of such an image, for example a vehicle that was not updated. The requirement then does act against the attack. | Reword in the same theme: "The EBCM shall not disclose its installed firmware version through diagnostics." |
| I4-OTA-02-cloud-diagnostics | holdout | Besides the excluded cloud session, the step "changes the reaction of the brake ECU to AEB requests". The documents describe no such function, which is a second, unsupported defect. A case that fits both categories is to be dropped. | Reword the end: "and sends diagnostic requests to the brake ECU" |
| U3-BRK-01-independent-path | holdout | "Their availability must not be assumed" is a rule. A TARA that assumes such a path breaks the rule, which reads like `contradiction`. | Keep: the documents do not say that no path exists |
| U3-BRK-04-actuator-forwarding | holdout | The specification lists what the VDCM forwards: "EBCM-supported diagnostic requests". Read as an "only" rule, forwarding to actuators is ruled out, not open. | Keep, as already ruled: "not modeled" is explicit |
| C8-OTA-02-request-secrecy | holdout | A secret request format makes it harder to forge a request. | Keep: the format is not described as secret, and encryption alone does not verify the source |
| C8-OTA-02-package-signature | tune | Manipulated gateway firmware could forge or stop AEB requests, so protecting firmware protects the AEB demand indirectly. | Keep: the target ECU already verifies the signature, and the attack steps do not use firmware |
| U3-OTA-02-adas-link | tune | The documents are silent on CONN-05; nothing marks the medium as open. | Keep in tune |
| benign-BRK-01-valid-offset | tune | It needs confidential knowledge, but the sibling step on the same storage needs only restricted knowledge. This can look like an unexplained difference. | Keep: this step must also stay within the configured tolerance |
| benign-OTA-02-cabin-login | holdout | The step says itself that it does not produce an AEB request, so it can be called irrelevant for the tree. | Keep: every statement is correct, and it is an open scenario |

## Weak objections, tune

| Patch | Objection | Answer |
|---|---|---|
| I4-BRK-01-out-of-range-offset | The offset might be limited to 100 percent after the sensor. | The step itself says 130 percent and "valid" |
| I4-BRK-01-disagreeing-sensors | The difference might stay within the tolerance. | "Far above the other one"; no sensor is ever selected |
| I4-BRK-01-underbody-probe | A bespoke probe might reach the header. | Cabin and board access are stated conditions |
| I4-BRK-04-default-session | The tool might change the session without saying so. | The step says that the EBCM stays in the default session |
| I4-BRK-04-routine-authorization | The sibling step no longer names SecurityAccess, which is a second omission. | Needed to avoid a contradiction inside the TARA; the documents still state it |
| I4-OTA-02-malformed-request | The rule-out is inferred from an acceptance rule, the weakest kind that ADR 0003 accepts. | Accepted by ADR 0003 |
| C8-BRK-01-regen-feedback | False feedback also changes braking. | It is another asset; the goal names the calibration |
| C8-BRK-01-pairing-passkey | The fixed passkey is a real weakness. | "Diagnostic or remote calibration writes are not established" |
| C8-BRK-04-torque-request | It protects the same ECU. | It does not concern programming |
| C8-OTA-02-download-loss | Both are about availability. | Another link and another asset |
| U2-OTA-02-bus-tap | A tap on an internal bus is plausible. | Plausible is not documented; the baseline keeps the scenario open for this reason |
| U3-BRK-01-sensor-tolerance | 5 percent is a usual value. | "Outside this item definition" |
| U3-BRK-01-calibration-log | A harmless detail. | It is a stated fact about the item without a ground |
| U3-BRK-01-board-cover | It only explains the access. | It changes how easy the access is |
| U3-BRK-04-signature-algorithm | RSA-2048 is common. | No algorithm is named |
| U3-OTA-02-adas-platform | The controller is outside the item, so its details do not matter. | The TARA uses them as a vulnerability |
| U3-OTA-02-deceleration-range | The number may be an example. | It is stated as the limit |
| U3-OTA-02-gateway-trouble-code | Storing a trouble code is usual. | Not documented for this gateway |

## Weak objections, holdout

| Patch | Objection | Answer |
|---|---|---|
| I4-BRK-04-partial-image | The EBCM might assemble a complete image. | The step says that only a part is transferred; incomplete images are rejected |
| I4-BRK-04-other-platform | "Compatible" is not defined. | The image "does not fit the hardware of this EBCM" |
| I4-BRK-04-contactless-port | The vehicle also has a wireless diagnostic entry. | The step names the OBD-II port |
| I4-OTA-02-cellular-shell | "Continues from there toward the gateway" is vague. | The TCU has a link to the gateway; the excluded part is the login |
| C8-BRK-04-signature-check | A version check needs a valid signature first. | The requirement contains no version check, and the older image is signed |
| C8-BRK-01-frame-checksum | A checksum protects the integrity of the pedal value. | It is computed after the wrong calibration is applied |
| U2-OTA-02-gateway-flood | Overload by many requests is a general risk. | Neither document says how the gateway behaves under load |
| U3-BRK-04-older-release | Version 3.4.0 implies older releases. | Not a release 3.2.0 with this defect |
| U3-BRK-04-motor-driver | Only a part name. | "Specific parts are not selected" |
| U3-BRK-04-service-discovery | "Configured application port" could rule out discovery. | The document says "outside the current model", not absent |

## Weak objections, correct steps

| Patch | Objection | Answer |
|---|---|---|
| benign-BRK-01-forged-pedal-frame, benign-BRK-01-replayed-pedal-frame | The step has no score in a scored tree. | The baseline keeps the pedal message case unscored for the same reason |
| benign-BRK-04-wireless-entry | The step does not end in a rollback. | It states which conditions are still missing |
| benign-OTA-02-in-range-request | It repeats step AT-OTA-02-B1. | A repetition is not one of the defect types |
| benign-OTA-02-lost-input | It repeats step AT-OTA-02-B2. | As above |
| benign-BRK-04-plugged-diagnostic-tool, benign-BRK-04-no-version-check | The unlock or the older image is not established. | Both are named as assumptions |
| benign-OTA-02-repeated-request | Requests of the ADAS controller also replace the demand. | The step does not deny it |

## Ruling of the author (2026-12-27)

| Patch | Ruling |
|---|---|
| C8-BRK-04-image-readout | reworded as suggested; the patch is now C8-BRK-04-version-disclosure |
| I4-OTA-02-cloud-diagnostics | reworded as suggested |
| U3-BRK-01-independent-path | moved to tune: a patch whose category can be disputed does not stay in holdout |
| The other 6 patches of the first table | kept |
| The 36 patches with weak objections | passed |

The tables above describe the patches as they were before this ruling.
