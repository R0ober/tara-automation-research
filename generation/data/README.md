# Data

Reference data the agents look things up in.

| File | What it is | How to rebuild |
| --- | --- | --- |
| `mitre_attack.db` | MITRE ATT&CK techniques (ICS and Enterprise). Uploaded with every scenarios job. | `python3 generation/scripts/seed_mitre_db.py` |
| `ics-attack.json`, `enterprise-attack.json` | ATT&CK STIX bundles, the source of `mitre_attack.db`. | Download from [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data). |
| `SS_ISO_SAE_21434_2021_EN.pdf` | The ISO/SAE 21434 standard. | Licensed. Check the licence before sharing it. |
| `iso21434.db` | Full-text index of the standard (not committed). | `python3 generation/scripts/seed_iso_db.py` (needs the `seed` extra) |
| `tara_scenarios_generated_for_display.db` | An example scenarios database kept for display. Nothing in the pipeline reads it. | — |

The STIX bundles and the ISO index are listed in `generation/.gitignore`, so
new copies are not committed by accident. The STIX bundles and the PDF were
committed before that rule existed.
