from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from experiments.evaluation.annotation_sheet import convert_sheet, load_sheet, main, migrate_sheet
from experiments.evaluation.run_evaluation import _labels


class AnnotationSheetTests(unittest.TestCase):
    def test_migration_restores_pack_traceability_and_conversion_seals(self) -> None:
        old_sheet: dict[str, Any] = {
            "pack_version": "1.0",
            "cases": [
                {
                    "case_id": "EV-001",
                    "change": {"change_id": "NVD-CVE-OLD", "note": "hint"},
                    "label": {
                        "decision": "review_required",
                        "affected_tara_elements": ["TS-1"],
                        "reason_class": "new_cve",
                        "confidence": "high",
                        "note": "label rationale",
                    },
                }
            ],
        }
        pack: dict[str, Any] = {
            "pack_version": "2.0",
            "annotation": {"completed_by": "reviewer"},
            "model": {"name": "review-model"},
            "cases": [
                {
                    "case_id": "EV-001",
                    "change": {"change_id": "EV-001", "summary": "blind input"},
                    "label": {"decision": None},
                }
            ],
        }

        migrated = migrate_sheet(old_sheet, pack)
        converted = convert_sheet(migrated)

        self.assertEqual(migrated["pack_version"], "2.0")
        self.assertEqual(migrated["cases"][0]["change"], pack["cases"][0]["change"])
        self.assertEqual(migrated["cases"][0]["label"], old_sheet["cases"][0]["label"])
        self.assertEqual(converted["labels"][0]["case_id"], "EV-001")
        self.assertEqual(converted["labels"][0]["decision"], "review_required")
        self.assertEqual(converted["annotation"], pack["annotation"])
        self.assertEqual(converted["model"], pack["model"])
        self.assertEqual(_labels(converted, Path("labels.json")), converted["labels"])

    def test_invalid_json_and_missing_sheet_return_controlled_errors(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            output_path = root / "labels.json"
            invalid_sheet = root / "invalid.json"
            invalid_sheet.write_text("{not json", encoding="utf-8")

            for sheet_path in (invalid_sheet, root / "missing.json"):
                with self.subTest(sheet=sheet_path.name):
                    status = main(
                        [
                            "convert",
                            "--sheet",
                            str(sheet_path),
                            "--output",
                            str(output_path),
                        ]
                    )

                    self.assertEqual(status, 2)
                    self.assertFalse(output_path.exists())

    def test_unknown_decision_returns_controlled_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            sheet_path = root / "completed.json"
            output_path = root / "labels.json"
            sheet_path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "case_id": "EV-001",
                                "label": {"decision": "unknown"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            status = main(
                [
                    "convert",
                    "--sheet",
                    str(sheet_path),
                    "--output",
                    str(output_path),
                ]
            )

            self.assertEqual(status, 2)
            self.assertFalse(output_path.exists())

    def test_migration_rejects_mismatched_case_ids(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            sheet_path = root / "completed.json"
            pack_path = root / "pack.json"
            output_path = root / "migrated.json"
            sheet_path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {"case_id": "EV-001", "label": {"decision": "no_review"}}
                        ]
                    }
                ),
                encoding="utf-8",
            )
            pack_path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {"case_id": "EV-002", "label": {"decision": None}}
                        ]
                    }
                ),
                encoding="utf-8",
            )

            status = main(
                [
                    "migrate",
                    "--sheet",
                    str(sheet_path),
                    "--pack",
                    str(pack_path),
                    "--output",
                    str(output_path),
                ]
            )

            self.assertEqual(status, 2)
            self.assertFalse(output_path.exists())

    def test_migration_cannot_replace_pack(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            sheet_path = root / "completed.json"
            pack_path = root / "pack.json"
            sheet_path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {"case_id": "EV-001", "label": {"decision": "no_review"}}
                        ]
                    }
                ),
                encoding="utf-8",
            )
            pack_path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {"case_id": "EV-001", "label": {"decision": None}}
                        ]
                    }
                ),
                encoding="utf-8",
            )

            status = main(
                [
                    "migrate",
                    "--sheet",
                    str(sheet_path),
                    "--pack",
                    str(pack_path),
                    "--output",
                    str(pack_path),
                ]
            )

            self.assertEqual(status, 2)

    def test_label_cannot_override_sheet_case_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            sheet_path = root / "completed.json"
            output_path = root / "labels.json"
            sheet_path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "case_id": "EV-001",
                                "label": {
                                    "case_id": "EV-002",
                                    "decision": "no_review",
                                },
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            status = main(
                [
                    "convert",
                    "--sheet",
                    str(sheet_path),
                    "--output",
                    str(output_path),
                ]
            )

            self.assertEqual(status, 2)
            self.assertFalse(output_path.exists())

    def test_in_place_migration_is_atomic_and_conversion_cannot_replace_sheet(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            sheet_path = root / "completed.json"
            pack_path = root / "pack.json"
            sheet_path.write_text(
                json.dumps(
                    {
                        "pack_version": "1.0",
                        "cases": [
                            {
                                "case_id": "EV-001",
                                "change": {"change_id": "OLD"},
                                "label": {"decision": "no_review"},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            pack_path.write_text(
                json.dumps(
                    {
                        "pack_version": "2.0",
                        "cases": [
                            {
                                "case_id": "EV-001",
                                "change": {"change_id": "EV-001"},
                                "label": {"decision": None},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            status = main(
                [
                    "migrate",
                    "--sheet",
                    str(sheet_path),
                    "--pack",
                    str(pack_path),
                    "--output",
                    str(sheet_path),
                ]
            )

            self.assertEqual(status, 0)
            self.assertEqual(load_sheet(sheet_path)["pack_version"], "2.0")
            self.assertEqual(list(root.glob(".completed.json.*.tmp")), [])
            original_sheet = sheet_path.read_bytes()
            status = main(
                [
                    "convert",
                    "--sheet",
                    str(sheet_path),
                    "--output",
                    str(sheet_path),
                ]
            )

            self.assertEqual(status, 2)
            self.assertEqual(sheet_path.read_bytes(), original_sheet)


if __name__ == "__main__":
    unittest.main()
