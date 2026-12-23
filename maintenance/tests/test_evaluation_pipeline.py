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
                            "source_url": "https://nvd.nist.gov/vuln/detail/CVE-0000-0001",
                            "cve_id": "CVE-0000-0001",
                            "cisa": {"known_ransomware_campaign_use": "Known"},
                            "source_snapshot": {"sha256": "private"},
                            "published": "2026-01-01T00:00:00Z",
                            "last_modified": "2026-01-02T00:00:00Z",
                            "nested": [{"match_criteria_id": "11111111-1111-1111-1111-111111111111"}],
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

    def build(self, mode: str = "dual") -> int:
        return build_annotation_pack.main(
            [
                "--dataset",
                str(self.dataset),
                "--tara",
                str(self.tara),
                "--architecture",
                str(self.architecture),
                "--annotation-mode",
                mode,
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

        for key in (
            "cisa",
            "source", "source_snapshot", "source_url", "cve_id", "note",
            "derived_transform", "published", "last_modified",
        ):
            self.assertNotIn(key, change)
        self.assertNotIn("match_criteria_id", json.dumps(change))
        self.assertEqual(change["change_id"], sheet["cases"][0]["case_id"])
        self.assertEqual(change["component_id"], "COMP-CASE-001")
        self.assertNotIn("labelled", json.dumps(sheet))
        readme = (self.dataset / "annotation-pack" / "README.md").read_text()
        self.assertIn("maintenance/", readme)
        self.assertIn("annotation_sheet.py convert", readme)
        self.assertIn("--sheet", readme)
        self.assertIn("--output", readme)
        self.assertIn("Return the completed sheet", readme)
        self.assertIn("separate output name", readme)
        self.assertIn("second independent annotation run", readme)

        completed = self.dataset / "annotation-pack" / "reviewer-notes.txt"
        completed.write_text("do not delete", encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.build()
        self.assertEqual(completed.read_text(encoding="utf-8"), "do not delete")


    def test_single_annotation_pack_uses_one_new_label_output(self) -> None:
        self.assertEqual(self.build(mode="single"), 0)
        readme = (self.dataset / "annotation-pack" / "README.md").read_text()

        self.assertIn("labels-model-new.json", readme)
        self.assertIn("one annotation run", readme)
        self.assertNotIn("second independent annotation run", readme)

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
    def fixture_inputs(self, root: Path) -> tuple[Path, Path]:
        architecture = root / "architecture.json"
        tara = root / "tara.json"
        architecture.write_text(json.dumps({"components": []}), encoding="utf-8")
        tara.write_text("{}\n", encoding="utf-8")
        return architecture, tara

    def test_variant_b_separates_original_and_derived_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            output = root / "evaluation"
            empty_nvd = root / "nvd"
            empty_nvd.mkdir()
            architecture, tara = self.fixture_inputs(root)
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
                patch.object(build_evaluation_set, "ROOT", root / "maintenance"),
                patch.object(build_evaluation_set, "NVD_DIR", empty_nvd),
                patch.object(build_evaluation_set, "ARCHITECTURE", architecture),
                patch.object(build_evaluation_set, "TARA", tara),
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
                self.assertNotIn("raw_sha256", case)
                self.assertNotIn("derived_record", case)
                self.assertNotIn("derived_sha256", case)
                raw_path = output / case["raw_record"]
                derived_path = output / "derived" / f"{case['cve_id']}.json"
                self.assertEqual(
                    case["derived_transform"], "cpe criteria version replaced with '-'"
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
                self.assertEqual(derived_rule["version_end_excluding"], "5.55")

            self.assertEqual(len(manifest["raw_records"]), 3)
            self.assertEqual(len(manifest["derived_records"]), 2)
            for record in manifest["raw_records"] + manifest["derived_records"]:
                self.assertEqual(
                    record["sha256"],
                    hashlib.sha256((output / record["path"]).read_bytes()).hexdigest(),
                )

            with (
                patch.object(build_evaluation_set, "ARCHITECTURE", architecture),
                patch.object(build_evaluation_set, "TARA", tara),
                self.assertRaises(SystemExit),
            ):
                build_evaluation_set.main(
                    ["--output", str(output), "--variant", "b", "--delay", "0"]
                )

    def test_regular_file_output_raises_controlled_system_exit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            architecture, tara = self.fixture_inputs(root)
            output = root / "evaluation"
            output.write_text("not a directory", encoding="utf-8")

            with (
                patch.object(build_evaluation_set, "ARCHITECTURE", architecture),
                patch.object(build_evaluation_set, "TARA", tara),
                self.assertRaises(SystemExit),
            ):
                build_evaluation_set.main(["--output", str(output), "--delay", "0"])

            self.assertEqual(output.read_text(encoding="utf-8"), "not a directory")



class EvaluationProfileTests(unittest.TestCase):
    def test_referenced_cves_collects_nested_identifiers(self) -> None:
        tara = {
            "a": "see cve-2020-25681 and CVE-2021-1234",
            "b": [{"c": "duplicate CVE-2020-25681"}, {"d": 5}],
        }
        self.assertEqual(
            build_evaluation_set.referenced_cves(tara),
            {"CVE-2020-25681", "CVE-2021-1234"},
        )

    def test_profiles_resolve_the_ota_adas_reference_artifacts(self) -> None:
        profile = build_evaluation_set.PROFILES["ota-adas"]
        self.assertEqual(profile["tara"], build_evaluation_set.OTA_ADAS_TARA)
        self.assertEqual(
            profile["architecture"], build_evaluation_set.OTA_ADAS_ARCHITECTURE
        )
        self.assertTrue(profile["tara"].is_file())
        self.assertTrue(profile["architecture"].is_file())
        self.assertEqual(profile["selection"], "balanced")
        self.assertFalse(profile["include_tracked_nvd"])

    def test_ota_adas_component_changes_are_anchored_to_the_architecture(self) -> None:
        architecture = json.loads(
            build_evaluation_set.OTA_ADAS_ARCHITECTURE.read_text(encoding="utf-8")
        )
        before = json.dumps(architecture, sort_keys=True)
        cases = build_evaluation_set.component_changes_ota_adas(architecture, "a")
        self.assertEqual(json.dumps(architecture, sort_keys=True), before)
        self.assertEqual(len(cases), 13)
        self.assertEqual(
            [case["change_id"] for case in cases],
            [f"EV-COMP-{index:03d}" for index in range(1, 14)],
        )
        for case in cases[:6]:
            old = case["before"]["security_configuration"]
            new = case["after"]["security_configuration"]
            changed = [key for key in old if old[key] != new[key]]
            self.assertEqual(len(changed), 1)
            self.assertNotEqual(old[changed[0]], new[changed[0]])

        broken = json.loads(json.dumps(architecture))
        for component in broken["components"]:
            if component["component_id"] == "COMP-TCU":
                for software in component["hosted_software"]:
                    if software["name"] == "ota_agent_daemon":
                        del software["security_configuration"]["runs_as_root"]
        with self.assertRaises(SystemExit):
            build_evaluation_set.component_changes_ota_adas(broken, "a")

        moved = json.loads(json.dumps(architecture))
        for component in moved["components"]:
            if component["component_id"] == "COMP-CLOUD":
                for software in component["hosted_software"]:
                    if software["name"] == "nginx":
                        software["version"] = "1.21.0"
        with self.assertRaises(SystemExit):
            build_evaluation_set.component_changes_ota_adas(moved, "a")

    def test_balanced_selection_spreads_products_and_forces_boundaries(self) -> None:
        entries = [
            {"component_id": "C1", "name": "alpha", "version": "1.0",
             "cpe": "cpe:2.3:a:acme:alpha:1.0:*:*:*:*:*:*:*"},
            {"component_id": "C2", "name": "beta", "version": "2.0",
             "cpe": "cpe:2.3:a:acme:beta:2.0:*:*:*:*:*:*:*"},
        ]

        def cve(cve_id: str, published: str, product: str, version: str) -> dict:
            return {
                "id": cve_id,
                "published": published,
                "vulnStatus": "Modified",
                "configurations": [{"nodes": [{"cpeMatch": [{
                    "criteria": f"cpe:2.3:a:acme:{product}:*:*:*:*:*:*:*:*",
                    "versionEndExcluding": version,
                    "vulnerable": True,
                }]}]}],
            }

        applicable = [
            cve("CVE-0000-0001", "2024-01-01", "alpha", "1.1"),
            cve("CVE-0000-0002", "2024-02-01", "alpha", "1.1"),
            cve("CVE-0000-0003", "2024-03-01", "alpha", "1.1"),
            cve("CVE-0000-0004", "2024-04-01", "beta", "2.1"),
            cve("CVE-0000-0005", "2024-01-15", "beta", "2.1"),
        ]
        chosen = build_evaluation_set.choose_cases(
            {"applicable": applicable},
            {"applicable": 4, "excluded": 0, "undecidable": 0},
            entries,
            {"CVE-0000-0001"},
            {"CVE-0000-0005": "2023-01-01"},
            "balanced",
        )
        ids = [item["id"] for item in chosen["applicable"]]
        self.assertEqual(len(ids), 4)
        self.assertIn("CVE-0000-0001", ids)  # referenced by the TARA
        self.assertIn("CVE-0000-0005", ids)  # applicable KEV transition
        # The remaining two slots alternate between products, newest first.
        self.assertEqual(ids[2:], ["CVE-0000-0003", "CVE-0000-0004"])

    def test_ota_adas_profile_builds_the_expected_strata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            output = root / "evaluation"
            architecture = root / "architecture.json"
            tara = root / "tara.json"
            architecture.write_text(
                build_evaluation_set.OTA_ADAS_ARCHITECTURE.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            tara.write_text(
                build_evaluation_set.OTA_ADAS_TARA.read_text(encoding="utf-8"),
                encoding="utf-8",
            )

            def cve(cve_id: str) -> dict:
                return {
                    "id": cve_id,
                    "published": "2024-01-01T00:00:00Z",
                    "vulnStatus": "Modified",
                    "configurations": [{"nodes": [{"cpeMatch": [{
                        "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                        "versionEndExcluding": "1.23.0",
                        "vulnerable": True,
                    }]}]}],
                }

            pools = [
                [cve("CVE-2099-0001"), cve("CVE-2023-44487")],
                [], [], [], [],
                [cve("CVE-2020-25681")],
            ]

            def classify(payload, entries):
                if payload["id"] in {"CVE-2099-0001", "CVE-2020-25681", "CVE-2023-44487"}:
                    return "applicable"
                return "excluded"

            def convert(document):
                payload = document["vulnerabilities"][0]["cve"]
                return [{
                    "change_id": f"NVD-{payload['id']}",
                    "type": "vulnerability",
                    "cve_id": payload["id"],
                    "configurations": [],
                }]

            with (
                patch.object(build_evaluation_set, "ROOT", root / "maintenance"),
                patch.object(build_evaluation_set, "query", side_effect=pools),
                patch.object(build_evaluation_set, "classify", side_effect=classify),
                patch.object(
                    build_evaluation_set, "kev_dates",
                    return_value={"CVE-2023-44487": "2023-10-10"},
                ),
                patch("tara_maintenance.nvd.nvd_to_changes", side_effect=convert),
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    build_evaluation_set.main([
                        "--profile", "ota-adas",
                        "--architecture", str(architecture),
                        "--tara", str(tara),
                        "--output", str(output),
                        "--delay", "0",
                    ]),
                    0,
                )

            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            cases = json.loads((output / "cases.json").read_text(encoding="utf-8"))["cases"]
            by_stratum: dict[str, list[str]] = {}
            for case in cases:
                by_stratum.setdefault(case["stratum"], []).append(case.get("cve_id") or "")
            self.assertEqual(manifest["profile"], "ota-adas")
            self.assertEqual(manifest["referenced_cves"], ["CVE-2020-25681"])
            self.assertEqual(by_stratum["S1"], ["CVE-2099-0001"])
            self.assertEqual(by_stratum["S2"], ["CVE-2020-25681"])
            self.assertEqual(by_stratum["S6"], ["CVE-2023-44487"])
            self.assertEqual(len(by_stratum["S5"]), 13)


if __name__ == "__main__":
    unittest.main()
