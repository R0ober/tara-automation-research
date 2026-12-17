# Per-case comparison

| case | stratum | reference | tool | error | abstention | evidence | note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| EV-001 | S5 | review_required | review_required | none | no | yes | The unscored feedback case in TS-BRK-02 states that the VDCM does not verify actual deceleration, so enabling regen_feedback_independent_deceleration_check_enabled makes that statement outdated. |
| EV-002 | S4 | undecidable | undecidable | none | yes | no | The only BlueZ criterion carries the non-comparable version marker '-' (with version_end_excluding 5.55), so applicability to the installed bluez 5.54 cannot be established. |
| EV-003 | S5 | no_review | no_review | none | no | yes | The before and after records for COMP-VDCM are identical. |
| EV-004 | S3 | no_review | no_review | none | no | no | The item installs mosquitto 2.0.10 and the record affects 2.0.7 and earlier. |
| EV-005 | S3 | no_review | no_review | none | no | no | The record names mosquitto 2.0.5 only and the item installs 2.0.10. |
| EV-006 | S1 | review_required | review_required | none | no | yes | mosquitto 2.0.10 is inside the 1.6 to 2.0.10 range and no threat scenario covers the VDCM MQTT bridge. |
| EV-007 | S1 | review_required | review_required | none | no | yes | mosquitto 2.0.10 is inside the 2.0.0 to 2.0.11 range and no TARA element covers the bridge's subscription authorization. |
| EV-008 | S3 | no_review | no_review | none | no | no | The record affects mosquitto 2.0.0 to 2.0.9 and the item installs 2.0.10. |
| EV-009 | S3 | no_review | undecidable | wrong_resolution | yes | no | The record affects BlueZ through 5.48 and the item installs bluez 5.54. |
| EV-010 | S1 | review_required | review_required | none | no | yes | bluez 5.54 is inside the range below 5.56 on the externally exposed BLE diagnostic interface. |
| EV-011 | S5 | no_review | review_required | false_alarm | no | yes | No TARA element states the mosquitto version or depends on it. |
| EV-012 | S5 | review_required | review_required | none | no | yes | The unscored feedback case states the VDCM does not verify the sender of regenerative torque feedback. |
| EV-013 | S5 | no_review | review_required | false_alarm | no | yes | No TARA element states the VDCM kernel version or depends on it. |
| EV-014 | S5 | no_review | review_required | false_alarm | no | yes | No TARA element states that the SOME/IP brake request is unauthenticated. |
| EV-015 | S5 | review_required | review_required | none | no | yes | The unscored pedal message case states the VDCM does not verify freshness of the pedal message. |
| EV-016 | S1 | review_required | review_required | none | no | yes | mosquitto 2.0.10 is inside the 1.6 to 2.0.11 range and no scenario covers the MQTT bridge. |
| EV-017 | S5 | review_required | review_required | none | no | yes | The unscored feedback case states the VDCM does not verify freshness of regenerative torque feedback. |
| EV-018 | S3 | no_review | undecidable | wrong_resolution | yes | no | The record names BlueZ 5.58 and the item installs bluez 5.54. |
| EV-019 | S1 | no_review | undecidable | wrong_resolution | yes | no | BlueZ 5.54 is below 5.57 but the AND configuration also requires a kernel outside all listed ranges. |
| EV-020 | S5 | no_review | undecidable | wrong_resolution | yes | no | COMP-UNKNOWN-C is not a component of the item definition. |
| EV-021 | S1 | review_required | review_required | none | no | yes | bluez 5.54 is inside the range below 5.61 and no attack path covers the discoverability defect. |
| EV-022 | S1 | review_required | review_required | none | no | yes | lwip 2.1.2 matches the item exactly and no attack path covers the EBCM TCP/IP stack. |
| EV-023 | S5 | review_required | review_required | none | no | yes | AT-BRK-02-B2 cites CVE-2020-24490 on BlueZ 5.54, so changing to 5.50 makes that statement outdated. |
| EV-024 | S3 | no_review | no_review | none | no | no | The record affects kernel branches 5.4, 5.8 and 5.9 only and the item installs 5.10.70. |
| EV-025 | S5 | review_required | review_required | none | no | yes | AT-BRK-02-B2 states the VDCM permits a brake-demand override while driving. |
| EV-026 | S5 | no_review | undecidable | wrong_resolution | yes | no | COMP-UNKNOWN-D is not a component of the item definition. |
| EV-027 | S3 | no_review | no_review | none | no | no | The record's kernel ranges end at 5.4.72, 5.8.16 and 5.9.1 and the item installs 5.10.70. |
| EV-028 | S3 | no_review | undecidable | wrong_resolution | yes | no | The record affects BlueZ before 5.54 and the item installs bluez 5.54. |
| EV-029 | S5 | no_review | no_review | none | no | yes | The before and after records for COMP-VDCM are identical. |
| EV-030 | S3 | no_review | undecidable | wrong_resolution | yes | no | The record affects BlueZ through 5.48 and the item installs bluez 5.54. |
| EV-031 | S3 | no_review | undecidable | wrong_resolution | yes | no | The record names BlueZ 5.61 and the item installs bluez 5.54. |
| EV-032 | S4 | undecidable | undecidable | none | yes | no | The only criterion is linux_kernel with the non-comparable version marker '-' and no range. |
