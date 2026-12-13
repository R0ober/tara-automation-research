from __future__ import annotations

import copy
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from tara_maintenance import InputError, evaluate_changes, load_json
from tara_maintenance.baseline import JsonObject
from tara_maintenance.evaluate import evaluate_dataset
from tara_maintenance.nvd import main as nvd_main
from tara_maintenance.nvd import nvd_to_changes

MAINTENANCE_DIR = Path(__file__).resolve().parents[1]
NVD_DIR = MAINTENANCE_DIR / "experiments" / "datasets" / "nvd-bbw"
TARA_PATH = (
    MAINTENANCE_DIR.parent
    / "shared"
    / "reference-tara"
    / "bbw"
    / "reference-tara.json"
)
ARCHITECTURE_PATH = (
    MAINTENANCE_DIR.parent / "shared" / "architecture" / "bbw" / "item-definition.json"
)
CVE_IDS = (
    "CVE-2020-12351",
    "CVE-2022-0847",
    "CVE-2021-34434",
    "CVE-2020-22284",
    "CVE-2014-4883",
    "CVE-2020-22283",
    "CVE-2024-3935",
    "CVE-2024-10525",
)


class NvdIntegrationTests(unittest.TestCase):
    tara: JsonObject
    architecture: JsonObject
    changes: list[JsonObject]

    def setUp(self) -> None:
        self.tara = load_json(TARA_PATH)
        self.architecture = load_json(ARCHITECTURE_PATH)
        self.changes = [
            change
            for cve_id in CVE_IDS
            for change in nvd_to_changes(load_json(NVD_DIR / f"{cve_id}.json"))
        ]

    def test_real_nvd_snapshots_drive_version_aware_decisions(self) -> None:
        report = evaluate_changes(self.tara, self.architecture, {"changes": self.changes})
        decisions = {
            item["vulnerability_id"]: item["decision"]
            for item in report["recommendations"]
        }

        self.assertEqual(
            decisions,
            {
                "CVE-2020-12351": "no_review",
                "CVE-2022-0847": "review_required",
                "CVE-2021-34434": "review_required",
                "CVE-2020-22284": "review_required",
                "CVE-2014-4883": "no_review",
                # A not-applicable version leaves applicability undetermined;
                # see docs/findings/0001-noncomparable-version-handling.md.
                "CVE-2020-22283": "unresolved",
                "CVE-2024-3935": "review_required",
                "CVE-2024-10525": "review_required",
            },
        )
        self.assertEqual(
            report["summary"],
            {"total": 8, "review_required": 5, "no_review": 2, "unresolved": 1},
        )

    def test_range_evidence_contains_nvd_match_criteria(self) -> None:
        report = evaluate_changes(self.tara, self.architecture, {"changes": self.changes})
        recommendations = {
            item["vulnerability_id"]: item for item in report["recommendations"]
        }

        dirty_pipe = recommendations["CVE-2022-0847"]["evidence"]["matched_cpe_rules"][0]
        mosquitto = recommendations["CVE-2021-34434"]["evidence"]["matched_cpe_rules"][0]
        excluded = recommendations["CVE-2020-12351"]
        self.assertEqual(dirty_pipe["match_criteria_id"], "22317905-77D0-46F0-A4F8-06B630002681")
        self.assertEqual(dirty_pipe["installed_version"], "5.10.70")
        self.assertEqual(mosquitto["match_criteria_id"], "07853BAC-AF86-4FF4-B0DB-FC0B91EE1E28")
        self.assertEqual(mosquitto["installed_version"], "2.0.10")
        self.assertTrue(excluded["evidence"]["excluded_software"])
        self.assertFalse(excluded["evidence"].get("existing_vulnerability_references"))
        self.assertEqual(
            recommendations["CVE-2022-0847"]["evidence"]["source"]["last_modified"],
            "2026-06-17T04:21:21.750",
        )
        self.assertEqual(
            recommendations["CVE-2022-0847"]["evidence"]["cisa"]["exploit_added"],
            "2022-04-25",
        )

    def test_nvd_adapter_preserves_description_status_and_cisa_evidence(self) -> None:
        dirty_pipe = next(
            change for change in self.changes if change["cve_id"] == "CVE-2022-0847"
        )

        self.assertIn("copy_page_to_iter_pipe", dirty_pipe["summary"])
        self.assertEqual(dirty_pipe["vulnerability_status"], "Analyzed")
        self.assertEqual(dirty_pipe["cisa"]["exploit_added"], "2022-04-25")
        self.assertTrue(dirty_pipe["configurations"])
        self.assertNotIn("affected_cpe_ranges", dirty_pipe)

    def test_new_vulnerability_with_unaffected_version_does_not_require_review(self) -> None:
        change = {
            "change_id": "UNAFFECTED",
            "type": "vulnerability",
            "cve_id": "CVE-2026-99999",
            "affected_cpes": ["cpe:2.3:a:eclipse:mosquitto:*:*:*:*:*:*:*:*"],
            "affected_cpe_ranges": [
                {
                    "cpe": "cpe:2.3:a:eclipse:mosquitto:*:*:*:*:*:*:*:*",
                    "version_start_including": "2.0.11",
                    "version_end_including": "2.0.12",
                }
            ],
            "source": "range regression test",
        }

        report = evaluate_changes(self.tara, self.architecture, {"changes": [change]})
        recommendation = report["recommendations"][0]

        self.assertEqual(recommendation["decision"], "no_review")
        self.assertTrue(recommendation["evidence"]["excluded_software"])

    def test_manual_nvd_labels_are_evaluated_from_external_changes(self) -> None:
        labels = load_json(NVD_DIR / "labels.json")

        result = evaluate_dataset(
            self.tara,
            self.architecture,
            labels,
            {"changes": self.changes},
        )

        self.assertFalse(result["synthetic"])
        # CVE-2020-22283 carries the pre-fix label "no_review"; the reviewer now
        # reports "unresolved" for its non-applicable version. The label is kept
        # unchanged on purpose so the disagreement stays visible; see
        # docs/findings/0001-noncomparable-version-handling.md.
        self.assertEqual(result["summary"]["decision_accuracy"], 7 / 8)
        self.assertEqual(result["summary"]["detection_recall"], 1.0)
        self.assertEqual(result["summary"]["false_positive_rate"], 0.0)
        self.assertEqual(result["summary"]["unresolved"], 1)

    def test_range_only_input_is_evaluated_without_duplicate_cpe_list(self) -> None:
        rule = {
            "cpe": "cpe:2.3:a:eclipse:mosquitto:*:*:*:*:*:*:*:*",
            "version_start_including": "2.0.0",
            "version_end_including": "2.0.11",
        }
        change = {
            "change_id": "RANGE-ONLY",
            "type": "vulnerability",
            "cve_id": "CVE-2026-99998",
            "affected_cpe_ranges": [rule],
            "source": "audit regression test",
        }

        report = evaluate_changes(self.tara, self.architecture, {"changes": [change]})

        self.assertEqual(report["recommendations"][0]["decision"], "review_required")

    def test_unknown_component_blocks_unaffected_version_no_review(self) -> None:
        rule = {
            "cpe": "cpe:2.3:a:eclipse:mosquitto:*:*:*:*:*:*:*:*",
            "version_end_including": "2.0.9",
        }
        change = {
            "change_id": "UNKNOWN-AND-EXCLUDED",
            "type": "vulnerability",
            "cve_id": "CVE-2026-99997",
            "affected_components": ["COMP-UNKNOWN"],
            "affected_cpe_ranges": [rule],
            "source": "audit regression test",
        }

        report = evaluate_changes(self.tara, self.architecture, {"changes": [change]})

        self.assertEqual(report["recommendations"][0]["decision"], "unresolved")


    def test_nvd_record_without_cpe_is_unresolved_not_invalid(self) -> None:
        document = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-99996",
                        "vulnStatus": "Awaiting Analysis",
                        "descriptions": [],
                    }
                }
            ]
        }
        changes = nvd_to_changes(document)

        report = evaluate_changes(self.tara, self.architecture, {"changes": changes})

        self.assertEqual(changes[0]["configurations"], [])
        for legacy_field in (
            "affected_components",
            "affected_cpes",
            "affected_cpe_ranges",
            "applicability_unknown",
        ):
            self.assertNotIn(legacy_field, changes[0])
        self.assertEqual(report["recommendations"][0]["decision"], "unresolved")
        evaluation = evaluate_dataset(
            self.tara,
            self.architecture,
            {
                "cases": [
                    {
                        "expected_decision": "unresolved",
                        "expected_components": [],
                        "change": changes[0],
                    }
                ]
            },
        )
        self.assertEqual(evaluation["summary"]["evidence_support_rate"], 1.0)

    def test_malformed_nvd_vulnerability_is_an_input_error(self) -> None:
        with self.assertRaises(InputError):
            nvd_to_changes({"vulnerabilities": [42]})

    def test_explicit_unknown_blocks_exclusion_no_review(self) -> None:
        rule = {
            "cpe": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
            "version_end_excluding": "5.10.60",
        }
        change = {
            "change_id": "FLAG-AND-EXCLUDED",
            "type": "vulnerability",
            "cve_id": "CVE-2026-99995",
            "affected_cpe_ranges": [rule],
            "applicability_unknown": True,
            "source": "audit regression test",
        }

        report = evaluate_changes(self.tara, self.architecture, {"changes": [change]})

        self.assertEqual(report["recommendations"][0]["decision"], "unresolved")


DELETE = object()


def minimal_nvd_document(*cve_ids: str) -> JsonObject:
    return {
        "vulnerabilities": [
            {"cve": {"id": cve_id, "descriptions": []}}
            for cve_id in (cve_ids or ("CVE-2026-0001",))
        ]
    }


def valid_nvd_document() -> JsonObject:
    document = minimal_nvd_document()
    document["vulnerabilities"][0]["cve"]["configurations"] = [
        {
            "operator": "AND",
            "nodes": [
                {
                    "operator": "OR",
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                            "matchCriteriaId": "00000000-0000-0000-0000-000000000001",
                        }
                    ],
                }
            ],
        }
    ]
    return document


def alter_document(document: JsonObject, path: tuple[object, ...], value: object) -> None:
    target = document
    for key in path[:-1]:
        target = target[key]
    if value is DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = value


class NvdNormalizationTests(unittest.TestCase):
    def test_configuration_tree_preserves_rules_ranges_and_source_indices(self) -> None:
        document = minimal_nvd_document()
        document["vulnerabilities"][0]["cve"]["configurations"] = [
            {
                "operator": "AND",
                "negate": True,
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                                "matchCriteriaId": "00000000-0000-0000-0000-000000000001",
                                "versionStartIncluding": "1.0",
                                "versionEndIncluding": "2.0",
                                "versionStartExcluding": "1.1",
                                "versionEndExcluding": "1.9",
                            },
                            {
                                "vulnerable": False,
                                "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                                "matchCriteriaId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                            },
                        ],
                    },
                    {
                        "operator": "AND",
                        "negate": True,
                        "cpeMatch": [
                            {
                                "vulnerable": False,
                                "criteria": "cpe:2.3:o:vendor:platform:*:*:*:*:*:*:*:*",
                                "matchCriteriaId": "00000000-0000-0000-0000-000000000002",
                            }
                        ],
                    },
                ],
            },
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:other:product:1.0:*:*:*:*:*:*:*",
                                "matchCriteriaId": "00000000-0000-0000-0000-000000000003",
                            }
                        ],
                    }
                ]
            },
        ]

        change = nvd_to_changes(document)[0]

        self.assertEqual(
            change["configurations"],
            [
                {
                    "config_index": 0,
                    "operator": "AND",
                    "negate": True,
                    "nodes": [
                        {
                            "node_index": 0,
                            "operator": "OR",
                            "negate": False,
                            "cpe_match": [
                                {
                                    "cpe_index": 0,
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                                    "match_criteria_id": "00000000-0000-0000-0000-000000000001",
                                    "version_start_including": "1.0",
                                    "version_end_including": "2.0",
                                    "version_start_excluding": "1.1",
                                    "version_end_excluding": "1.9",
                                },
                                {
                                    "cpe_index": 1,
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                                    "match_criteria_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                                },
                            ],
                        },
                        {
                            "node_index": 1,
                            "operator": "AND",
                            "negate": True,
                            "cpe_match": [
                                {
                                    "cpe_index": 0,
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:o:vendor:platform:*:*:*:*:*:*:*:*",
                                    "match_criteria_id": "00000000-0000-0000-0000-000000000002",
                                }
                            ],
                        },
                    ],
                },
                {
                    "config_index": 1,
                    "negate": False,
                    "nodes": [
                        {
                            "node_index": 0,
                            "operator": "OR",
                            "negate": False,
                            "cpe_match": [
                                {
                                    "cpe_index": 0,
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:other:product:1.0:*:*:*:*:*:*:*",
                                    "match_criteria_id": "00000000-0000-0000-0000-000000000003",
                                }
                            ],
                        }
                    ],
                },
            ],
        )
        for legacy_field in (
            "affected_components",
            "affected_cpes",
            "affected_cpe_ranges",
            "applicability_unknown",
        ):
            self.assertNotIn(legacy_field, change)

    def test_missing_or_empty_configurations_normalize_to_empty(self) -> None:
        for configurations in (DELETE, []):
            with self.subTest(configurations=configurations):
                document = minimal_nvd_document()
                if configurations is not DELETE:
                    document["vulnerabilities"][0]["cve"]["configurations"] = configurations
                change = nvd_to_changes(document)[0]
                self.assertEqual(change["configurations"], [])
                self.assertEqual(
                    change["source_snapshot"],
                    {
                        "snapshot_id": None,
                        "sha256": None,
                        "api_timestamp": None,
                        "api_url": None,
                    },
                )

    def test_provenance_populates_source_snapshot_without_rehashing(self) -> None:
        provenance = {
            "snapshot_id": "dataset/snapshot.json",
            "sha256": "A" * 64,
            "api_timestamp": "2026-11-22T09:54:08.673",
            "source_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001",
        }

        change = nvd_to_changes(minimal_nvd_document(), provenance=provenance)[0]

        self.assertEqual(
            change["source_snapshot"],
            {
                "snapshot_id": "dataset/snapshot.json",
                "sha256": "A" * 64,
                "api_timestamp": "2026-11-22T09:54:08.673",
                "api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001",
            },
        )

    def test_invalid_provenance_is_an_input_error(self) -> None:
        valid = {
            "snapshot_id": "dataset/snapshot.json",
            "sha256": "a" * 64,
            "api_timestamp": "timestamp",
            "source_url": "https://example.test/source",
        }
        cases = [
            "not an object",
            {},
            {**valid, "snapshot_id": ""},
            {**valid, "api_timestamp": None},
            {**valid, "source_url": "  "},
            {**valid, "sha256": "a" * 63},
            {**valid, "sha256": "g" * 64},
        ]
        for provenance in cases:
            with self.subTest(provenance=provenance):
                with self.assertRaises(InputError):
                    nvd_to_changes(minimal_nvd_document(), provenance=provenance)

    def test_malformed_configuration_structures_are_input_errors(self) -> None:
        root = ("vulnerabilities", 0, "cve", "configurations")
        node = root + (0, "nodes", 0)
        match = node + ("cpeMatch", 0)
        cases = [
            ("null configurations", root, None),
            ("object configurations", root, {}),
            ("non-object configuration", root + (0,), 42),
            ("missing nodes", root + (0, "nodes"), DELETE),
            ("null nodes", root + (0, "nodes"), None),
            ("empty nodes", root + (0, "nodes"), []),
            ("invalid configuration operator", root + (0, "operator"), "XOR"),
            ("null configuration negate", root + (0, "negate"), None),
            ("non-object node", node, 42),
            ("children", node + ("children",), []),
            ("null children", node + ("children",), None),
            ("missing node operator", node + ("operator",), DELETE),
            ("invalid node operator", node + ("operator",), "and"),
            ("null node negate", node + ("negate",), None),
            ("missing cpeMatch", node + ("cpeMatch",), DELETE),
            ("empty cpeMatch", node + ("cpeMatch",), []),
            ("object cpeMatch", node + ("cpeMatch",), {}),
            ("non-object match", match, 42),
            ("missing vulnerable", match + ("vulnerable",), DELETE),
            ("null vulnerable", match + ("vulnerable",), None),
            ("integer vulnerable", match + ("vulnerable",), 1),
            ("missing criteria", match + ("criteria",), DELETE),
            ("non-string criteria", match + ("criteria",), 42),
            ("missing matchCriteriaId", match + ("matchCriteriaId",), DELETE),
            ("empty matchCriteriaId", match + ("matchCriteriaId",), ""),
            ("malformed matchCriteriaId", match + ("matchCriteriaId",), "not-a-uuid"),
            (
                "non-UUID matchCriteriaId",
                match + ("matchCriteriaId",),
                "00000000-0000-0000-0000-00000000000g",
            ),
        ]
        for name, path, value in cases:
            with self.subTest(name=name):
                document = valid_nvd_document()
                alter_document(document, path, value)
                with self.assertRaises(InputError):
                    nvd_to_changes(document)

        for range_field in (
            "versionStartIncluding",
            "versionEndIncluding",
            "versionStartExcluding",
            "versionEndExcluding",
        ):
            with self.subTest(range_field=range_field):
                document = valid_nvd_document()
                alter_document(document, match + (range_field,), None)
                with self.assertRaises(InputError):
                    nvd_to_changes(document)


class NvdCommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.directory = Path(self.temporary_directory.name)

    def write_snapshot(self, name: str, *cve_ids: str) -> Path:
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(minimal_nvd_document(*cve_ids)) + "\n").encode("utf-8")
        path.write_bytes(raw)
        return path

    def record_for(self, path: Path, file_name: str | None = None) -> JsonObject:
        return {
            "file": file_name or path.name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "source_url": f"https://example.test/{path.name}",
            "api_timestamp": "2026-11-22T09:54:08.673",
        }

    def write_manifest(self, name: str, records: list[JsonObject]) -> Path:
        path = self.directory / name
        path.write_text(
            json.dumps({"dataset_id": "dataset", "records": records}), encoding="utf-8"
        )
        return path

    def run_nvd(
        self, inputs: list[Path], output: Path, manifest: Path | None = None
    ) -> tuple[int, str]:
        arguments = []
        if manifest is not None:
            arguments.extend(("--manifest", str(manifest)))
        arguments.extend(str(path) for path in inputs)
        arguments.extend(("--output", str(output)))
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = nvd_main(arguments)
        return status, stderr.getvalue()

    def test_tracked_changes_regenerate_from_eight_raw_snapshots(self) -> None:
        inputs = sorted(NVD_DIR.glob("CVE-*.json"))
        output = self.directory / "changes.json"
        self.assertEqual(len(inputs), 8)

        status, error = self.run_nvd(inputs, output, NVD_DIR / "manifest.json")

        self.assertEqual(status, 0, error)
        self.assertEqual(
            output.read_bytes(), (NVD_DIR / "changes.json").read_bytes()
        )
        converted = load_json(output)
        self.assertEqual(len(converted["changes"]), 8)
        manifest = load_json(NVD_DIR / "manifest.json")
        self.assertEqual(len(manifest["records"]), 8)
        records = {record["cve_id"]: record for record in manifest["records"]}
        self.assertEqual(
            set(records), {change["cve_id"] for change in converted["changes"]}
        )
        for change in converted["changes"]:
            self.assertTrue(change["configurations"])
            record = records[change["cve_id"]]
            snapshot = NVD_DIR / record["file"]
            self.assertEqual(
                hashlib.sha256(snapshot.read_bytes()).hexdigest(), record["sha256"]
            )
            self.assertEqual(
                change["source_snapshot"],
                {
                    "snapshot_id": f"{manifest['dataset_id']}/{record['file']}",
                    "sha256": record["sha256"],
                    "api_timestamp": record["api_timestamp"],
                    "api_url": record["source_url"],
                },
            )

    def test_manifest_provenance_and_manifest_parent_resolution(self) -> None:
        snapshot = self.write_snapshot("data/input.json", "CVE-2026-0002")
        record = self.record_for(snapshot, "data/input.json")
        manifest = self.write_manifest("manifest.json", [record])
        output = self.directory / "changes.json"

        status, error = self.run_nvd([snapshot], output, manifest)

        self.assertEqual(status, 0, error)
        snapshot_evidence = load_json(output)["changes"][0]["source_snapshot"]
        self.assertEqual(
            snapshot_evidence,
            {
                "snapshot_id": "dataset/data/input.json",
                "sha256": record["sha256"],
                "api_timestamp": record["api_timestamp"],
                "api_url": record["source_url"],
            },
        )

    def test_raw_hash_mismatch_produces_no_converted_output(self) -> None:
        valid = self.write_snapshot("valid.json", "CVE-2026-0001")
        changed = self.write_snapshot("changed.json", "CVE-2026-0002")
        valid_record = self.record_for(valid)
        changed_record = self.record_for(changed)
        manifest = self.write_manifest("manifest.json", [valid_record, changed_record])
        changed.write_bytes(changed.read_bytes() + b"\n")
        output = self.directory / "changes.json"

        status, error = self.run_nvd([valid, changed], output, manifest)

        self.assertEqual(status, 2)
        self.assertIn("SHA-256 mismatch", error)
        self.assertFalse(output.exists())

    def test_unmatched_duplicate_and_ambiguous_manifest_matches_fail(self) -> None:
        snapshot = self.write_snapshot("input.json")
        other = self.write_snapshot("other.json", "CVE-2026-0002")
        record = self.record_for(snapshot)
        cases = {
            "unmatched": ([self.record_for(other)], "no manifest record"),
            "duplicate": ([record, copy.deepcopy(record)], "duplicate"),
            "ambiguous": (
                [record, {**copy.deepcopy(record), "file": "./input.json"}],
                "ambiguous",
            ),
        }
        for name, (records, message) in cases.items():
            with self.subTest(name=name):
                manifest = self.write_manifest(f"{name}.json", records)
                output = self.directory / f"{name}-changes.json"
                status, error = self.run_nvd([snapshot], output, manifest)
                self.assertEqual(status, 2)
                self.assertIn(message, error)
                self.assertFalse(output.exists())

    def test_input_order_and_document_order_override_manifest_order(self) -> None:
        first = self.write_snapshot("first.json", "CVE-2026-0002", "CVE-2026-0001")
        second = self.write_snapshot("second.json", "CVE-2026-0003")
        manifest = self.write_manifest(
            "manifest.json", [self.record_for(second), self.record_for(first)]
        )

        for name, inputs, expected in (
            ("forward", [first, second], ["CVE-2026-0002", "CVE-2026-0001", "CVE-2026-0003"]),
            ("reverse", [second, first], ["CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0001"]),
        ):
            with self.subTest(order=name):
                output = self.directory / f"{name}.json"
                status, error = self.run_nvd(inputs, output, manifest)
                self.assertEqual(status, 0, error)
                changes = load_json(output)["changes"]
                self.assertEqual([change["cve_id"] for change in changes], expected)

    def test_cli_without_manifest_emits_four_null_snapshot_fields(self) -> None:
        snapshot = self.write_snapshot("input.json")
        output = self.directory / "changes.json"

        status, error = self.run_nvd([snapshot], output)

        self.assertEqual(status, 0, error)
        self.assertEqual(
            load_json(output)["changes"][0]["source_snapshot"],
            {
                "snapshot_id": None,
                "sha256": None,
                "api_timestamp": None,
                "api_url": None,
            },
        )

if __name__ == "__main__":
    unittest.main()
