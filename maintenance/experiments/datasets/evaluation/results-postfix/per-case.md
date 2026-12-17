# Per-case comparison

| case | stratum | reference | tool | error | abstention | evidence | note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| EV-001 | S1 | review_required | review_required | none | no | yes | Mosquitto 2.0.10 is inside the <2.0.16 affected range, and no threat scenario or attack path covers the VDCM MQTT bridge. |
| EV-002 | S3 | no_review | no_review | none | no | no | The record pins BlueZ to version 5.66 while the item runs 5.54, so the installed version is outside the affected set. |
| EV-003 | S3 | no_review | no_review | none | no | no | CVE-2023-44431 applies to BlueZ 5.66 only, and the item's 5.54 is outside that version. |
| EV-004 | S1 | review_required | review_required | none | no | yes | Mosquitto 2.0.10 lies in the [1.3.2, 2.0.16) range and the TARA has no path for the VDCM MQTT bridge. |
| EV-005 | S5 | review_required | review_required | none | no | yes | BlueZ moves from 5.54 to 5.66, making the reference to CVE-2020-24490 on BlueZ 5.54 in AT-BRK-02-B2 outdated. |
| EV-006 | S5 | review_required | review_required | none | no | yes | UDS 0x2F now requires authorization, which changes the missing-authority condition recorded in AT-BRK-02-B2 and its Medium feasibility score. |
| EV-007 | S5 | review_required | review_required | none | no | yes | Disabling the brake override while driving removes the operating condition on which AT-BRK-02-B2 and CSR-BRK-02.2 rest. |
| EV-008 | S3 | no_review | no_review | none | no | no | CVE-2023-51594 applies to BlueZ 5.66 only, and the installed version is 5.54. |
| EV-009 | S3 | no_review | no_review | none | no | no | The affected range starts at BlueZ 5.66, above the installed 5.54. |
| EV-010 | S3 | no_review | no_review | none | no | no | CVE-2023-51592 applies to BlueZ 5.66 only, and the item runs 5.54. |
| EV-011 | S5 | no_review | undecidable | wrong_resolution | yes | no | COMP-UNKNOWN-A is absent from the item definition. |
| EV-012 | S1 | review_required | review_required | none | no | yes | Mosquitto 2.0.10 is below the 2.0.19 fix boundary and no TARA scenario or attack path covers the MQTT bridge. |
| EV-013 | S3 | no_review | no_review | none | no | no | CVE-2023-51580 applies to BlueZ 5.66 only, and the item runs 5.54. |
| EV-014 | S1 | review_required | review_required | none | no | yes | BlueZ 5.54 is below the 5.59 fix and no attack path covers this AVRCP information disclosure. |
| EV-015 | S3 | no_review | no_review | none | no | no | CVE-2024-8805 applies to BlueZ 5.77 only, and the installed version is 5.54. |
| EV-016 | S1 | review_required | review_required | none | no | yes | BlueZ 5.54 is below 5.59 and the TARA has no AVDTP denial-of-service path. |
| EV-017 | S3 | no_review | no_review | none | no | no | CVE-2023-27349 applies to BlueZ 5.66 only, and the item runs 5.54. |
| EV-018 | S3 | no_review | no_review | none | no | no | CVE-2023-51589 applies to BlueZ 5.66 only, and the item runs 5.54. |
| EV-019 | S5 | no_review | review_required | false_alarm | no | yes | The kernel move from 5.10.70 to 5.10.102 is not referenced by any TARA assumption, rating, or treatment. |
| EV-020 | S5 | review_required | review_required | none | no | yes | TS-BRK-01's unscored_pedal_message_case asserts the VDCM does not verify the pedal sender; the change makes that statement false. |
| EV-021 | S4 | undecidable | undecidable | none | yes | no | Every CPE in CVE-1999-0524 uses the non-comparable version marker -, so applicability to Linux 5.10.70 cannot be established. |
| EV-022 | S2 | no_review | review_required | false_alarm | no | yes | The cited CVE is referenced in AT-BRK-02-B2; the NVD record's kernel entries are non-vulnerable platform constraints, not affected ranges, so nothing contradicts the reference. |
| EV-023 | S5 | no_review | no_review | none | no | yes | The before and after states are identical. |
| EV-024 | S1 | review_required | review_required | none | no | yes | Mosquitto 2.0.10 lies in the [1.3.2, 2.0.19) range and no TARA element covers this MQTT defect. |
| EV-025 | S1 | review_required | review_required | none | no | yes | Mosquitto 2.0.10 is below the 2.0.16 fix boundary and no TARA path covers the MQTT bridge. |
| EV-026 | S5 | no_review | no_review | none | no | yes | The before and after states are identical. |
| EV-027 | S5 | no_review | review_required | false_alarm | no | yes | Enabling SOME/IP TLS/IPsec is not relied on by any scored attack path, assumption, or treatment in the TARA. |
| EV-028 | S6 | review_required | review_required | none | no | yes | Linux 5.10.70 lies in the [5.8, 5.10.102) affected range and no TARA scenario covers local privilege escalation on the VDCM. |
| EV-029 | S1 | review_required | review_required | none | no | yes | BlueZ 5.54 is below the 5.65 fix and no TARA path covers this BlueZ defect. |
| EV-030 | S1 | review_required | review_required | none | no | yes | BlueZ 5.54 is below the 5.63 fix and no attack path covers this heap overflow. |
| EV-031 | S1 | review_required | review_required | none | no | yes | Mosquitto 2.0.10 lies in the [2.0.0, 2.0.19) range and no TARA path covers the MQTT bridge. |
| EV-032 | S1 | review_required | review_required | none | no | yes | BlueZ 5.54 is below the 5.65 fix and no TARA path covers this BlueZ defect. |
| EV-033 | S5 | review_required | review_required | none | no | yes | Disabling the regen-feedback E2E CRC removes the CRC check recorded in TS-BRK-02 and the integrity basis of CSR-BRK-02.1. |
| EV-034 | S5 | no_review | review_required | false_alarm | no | yes | Dropping root for the blending coordinator is not referenced by any TARA element or assumption. |
| EV-035 | S5 | no_review | review_required | false_alarm | no | yes | The mosquitto move from 2.0.10 to 2.0.18 is not referenced by any TARA element or assumption. |
| EV-036 | S5 | no_review | undecidable | wrong_resolution | yes | no | COMP-UNKNOWN-B is absent from the item definition. |
| EV-037 | S4 | undecidable | undecidable | none | yes | no | The lwIP CPE carries the non-comparable version - and the summary names only git head, so the installed lwIP 2.1.2 cannot be placed in the affected range. |
| EV-038 | S3 | no_review | no_review | none | no | no | The affected range for CVE-2023-50230 starts at BlueZ 5.66, above the installed 5.54. |
