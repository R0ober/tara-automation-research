from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from experiments.evaluation import build_annotation_pack, build_evaluation_set


class AnnotationPackTests(unittest.TestCase):
    temporary_directory: tempfile.TemporaryDirectory[str]
    root: Path
    dataset: Path
    tara: Path
    architecture: Path

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.dataset = self.root / "dataset"
        self.dataset.mkdir()
        self.tara = self.root / "tara.json"
        self.architecture = self.root / "architecture.json"
        self.tara.write_text(json.dumps({"tara_metadata": {}}), encoding="utf-8")
        self.architecture.write_text(
            json.dumps({"components": [{"component_id": "COMP-KNOWN"}]}),
            encoding="utf-8",
        )
        (self.dataset / "cases.json").write_text(
            json.dumps(
                {
                    "cases": [
                        {
                            "case_id": "INTERNAL-S4",
                            "stratum": "S4",
                            "change_id": "NVD-INTERNAL",
                            "cve_id": "CVE-0000-0001",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        (self.dataset / "changes.json").write_text(
            json.dumps(
                {
                    "changes": [
                        {
                            "change_id": "NVD-INTERNAL",
                            "type": "component_change",
                            "component_id": "COMP-UNKNOWN-A",
                            "before": {},
                            "after": {},
                            "source": "derived fixture",
                            "source_snapshot": {"sha256": "private"},
                            "note": "component outside the reference architecture",
                            "derived_transform": "unknown version",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def build(self) -> int:
        return build_annotation_pack.main(
            [
                "--dataset",
                str(self.dataset),
                "--tara",
                str(self.tara),
                "--architecture",
                str(self.architecture),
            ]
        )

    def test_rebuild_refuses_non_generated_files_without_deleting_labels(self) -> None:
        pack = self.dataset / "annotation-pack"
        pack.mkdir()
        labelled = pack / "annotation-sheet.labelled.json"
        labelled.write_text('{"completed": true}\n', encoding="utf-8")

        with self.assertRaises(SystemExit):
            self.build()

        self.assertEqual(labelled.read_text(encoding="utf-8"), '{"completed": true}\n')
        self.assertFalse((pack / "annotation-sheet.json").exists())

    def test_blind_sheet_removes_provenance_and_hint_identifiers(self) -> None:
        self.assertEqual(self.build(), 0)
        sheet = json.loads(
            (self.dataset / "annotation-pack" / "annotation-sheet.json").read_text()
        )
        change = sheet["cases"][0]["change"]

        for key in ("source", "source_snapshot", "note", "derived_transform"):
            self.assertNotIn(key, change)
        self.assertEqual(change["change_id"], sheet["cases"][0]["case_id"])
        self.assertNotIn("UNKNOWN", change["component_id"])
        self.assertNotIn("labelled", json.dumps(sheet))

        completed = self.dataset / "annotation-pack" / "reviewer-notes.txt"
        completed.write_text("do not delete", encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.build()
        self.assertEqual(completed.read_text(encoding="utf-8"), "do not delete")


    def test_vulnerability_change_does_not_gain_a_component_id(self) -> None:
        changes_path = self.dataset / "changes.json"
        document = json.loads(changes_path.read_text())
        change = document["changes"][0]
        change["type"] = "vulnerability"
        del change["component_id"]
        changes_path.write_text(json.dumps(document), encoding="utf-8")

        self.assertEqual(self.build(), 0)

        sheet = json.loads(
            (self.dataset / "annotation-pack" / "annotation-sheet.json").read_text()
        )
        self.assertNotIn("component_id", sheet["cases"][0]["change"])


class EvaluationSetTests(unittest.TestCase):
    def test_variant_b_separates_original_and_derived_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            output = root / "evaluation"
            empty_nvd = root / "nvd"
            empty_nvd.mkdir()
            cves = [
                {
                    "id": f"CVE-2026-{index:04d}",
                    "published": f"2026-01-0{index}T00:00:00Z",
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "criteria": "cpe:2.3:a:bluez:bluez:5.54:*:*:*:*:*:*:*",
                                            "versionEndExcluding": "5.55",
                                            "vulnerable": True,
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
                for index in range(1, 4)
            ]

            def convert(document):
                cve = document["vulnerabilities"][0]["cve"]
                rule = dict(cve["configurations"][0]["nodes"][0]["cpeMatch"][0])
                rule["version_end_excluding"] = rule.pop("versionEndExcluding")
                return [
                    {
                        "change_id": f"NVD-{cve['id']}",
                        "type": "vulnerability",
                        "cve_id": cve["id"],
                        "configurations": [{"nodes": [{"cpe_match": [rule]}]}],
                    }
                ]

            queries = [cves, [], [], [], []]
            with (
                patch.object(build_evaluation_set, "NVD_DIR", empty_nvd),
                patch.object(build_evaluation_set, "query", side_effect=queries),
                patch.object(build_evaluation_set, "classify", return_value="applicable"),
                patch.object(build_evaluation_set, "component_changes", return_value=[]),
                patch.object(build_evaluation_set, "kev_dates", return_value={}),
                patch("tara_maintenance.nvd.nvd_to_changes", side_effect=convert),
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    build_evaluation_set.main(
                        ["--output", str(output), "--variant", "b", "--delay", "0"]
                    ),
                    0,
                )

            cases_document = json.loads((output / "cases.json").read_text())
            changes_document = json.loads((output / "changes.json").read_text())
            manifest = json.loads((output / "manifest.json").read_text())
            derived_cases = [case for case in cases_document["cases"] if case["stratum"] == "S4"]
            self.assertEqual(len(derived_cases), 2)

            for case in derived_cases:
                raw_path = output / case["raw_record"]
                derived_path = output / case["derived_record"]
                self.assertEqual(
                    hashlib.sha256(raw_path.read_bytes()).hexdigest(), case["raw_sha256"]
                )
                self.assertEqual(
                    hashlib.sha256(derived_path.read_bytes()).hexdigest(),
                    case["derived_sha256"],
                )
                raw_rule = json.loads(raw_path.read_text())["vulnerabilities"][0]["cve"][
                    "configurations"
                ][0]["nodes"][0]["cpeMatch"][0]
                self.assertIn(":5.54:", raw_rule["criteria"])
                self.assertEqual(raw_rule["versionEndExcluding"], "5.55")

                snapshot = json.loads(derived_path.read_text())["change"]
                change = next(
                    item
                    for item in changes_document["changes"]
                    if item["change_id"] == case["change_id"]
                )
                self.assertEqual(snapshot, change)
                derived_rule = change["configurations"][0]["nodes"][0]["cpe_match"][0]
                self.assertIn(":-:", derived_rule["criteria"])
                self.assertNotIn("versionEndExcluding", derived_rule)
                self.assertNotIn("version_end_excluding", derived_rule)

            self.assertEqual(len(manifest["raw_records"]), 3)
            self.assertEqual(len(manifest["derived_records"]), 2)
            with self.assertRaises(SystemExit):
                build_evaluation_set.main(
                    ["--output", str(output), "--variant", "b", "--delay", "0"]
                )


if __name__ == "__main__":
    unittest.main()
