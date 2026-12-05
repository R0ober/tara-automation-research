from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from tara_maintenance import InputError, evaluate_changes, load_json
from tara_maintenance.baseline import JsonObject
from tara_maintenance.cpe import parse_cpe23
from tara_maintenance.nvd_update import (
    diff_nvd_snapshots,
    main as nvd_diff_main,
    validate_cve_update,
)

MAINTENANCE_DIR = Path(__file__).resolve().parents[1]
UPDATE_DIR = MAINTENANCE_DIR / "experiments" / "datasets" / "nvd-updates"
FIELDS = [
    "last_modified",
    "vulnerability_status",
    "cvss",
    "cisa",
    "descriptions",
    "configurations",
]
DELETE = object()


def make_document(cve_id: str = "CVE-2026-0001") -> JsonObject:
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2026-01-01T00:00:00.000",
                    "lastModified": "2026-01-02T00:00:00.000",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Synthetic description."}],
                }
            }
        ]
    }


def provenance(name: str, sha256: str) -> JsonObject:
    return {
        "snapshot_id": f"synthetic/{name}.json",
        "sha256": sha256,
        "api_timestamp": "2026-01-03T00:00:00.000",
        "source_url": f"https://example.test/nvd/{name}",
    }


def compare(previous: JsonObject, current: JsonObject) -> JsonObject:
    return diff_nvd_snapshots(
        previous,
        current,
        previous_provenance=provenance("previous", "a" * 64),
        current_provenance=provenance("current", "b" * 64),
    )


def alter(document: JsonObject, path: tuple[object, ...], value: object) -> None:
    target = document
    for key in path[:-1]:
        target = target[key]
    if value is DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = value


def metric(version: str = "3.1") -> JsonObject:
    return {
        "source": "nvd@nist.gov",
        "type": "Primary",
        "cvssData": {
            "version": version,
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "baseScore": 9.8,
            "baseSeverity": "CRITICAL",
        },
        "exploitabilityScore": 3.9,
        "impactScore": 5.9,
        "versionSpecificAuxiliary": "original",
    }


def add_configurations(document: JsonObject) -> None:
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
                            "matchCriteriaId": "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
                            "versionStartIncluding": "1.0",
                            "versionEndIncluding": "4.0",
                            "versionStartExcluding": "0.9",
                            "versionEndExcluding": "4.1",
                        },
                        {
                            "vulnerable": False,
                            "criteria": "cpe:2.3:o:vendor:platform:*:*:*:*:*:*:*:*",
                            "matchCriteriaId": "CCCCCCCC-CCCC-4CCC-8CCC-CCCCCCCCCCCC",
                        },
                    ],
                }
            ],
        },
        {
            "nodes": [
                {
                    "operator": "AND",
                    "negate": True,
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:vendor:other:*:*:*:*:*:*:*:*",
                            "matchCriteriaId": "DDDDDDDD-DDDD-4DDD-8DDD-DDDDDDDDDDDD",
                        }
                    ],
                }
            ],
        },
    ]


def fixture_change(name: str) -> JsonObject:
    previous_path = UPDATE_DIR / name / "previous.json"
    current_path = UPDATE_DIR / name / "current.json"
    manifest = load_json(UPDATE_DIR / "manifest.json")
    records = {record["file"]: record for record in manifest["records"]}

    def input_provenance(path: Path, relative: str) -> JsonObject:
        record = records[relative]
        return {
            "snapshot_id": f"{manifest['dataset_id']}/{relative}",
            "sha256": record["sha256"],
            "api_timestamp": record["api_timestamp"],
            "source_url": record["source_url"],
        }

    return diff_nvd_snapshots(
        load_json(previous_path),
        load_json(current_path),
        previous_provenance=input_provenance(previous_path, f"{name}/previous.json"),
        current_provenance=input_provenance(current_path, f"{name}/current.json"),
    )


def evaluation_architecture() -> JsonObject:
    return {
        "item_definition": {"item_id": "ITEM-NVD-UPDATES"},
        "components": [
            {
                "component_id": "COMP-APP",
                "name": "Application",
                "hosted_software": [
                    {
                        "name": "Widget",
                        "version": "1.0",
                        "cpe": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
                    }
                ],
            }
        ],
    }


def evaluation_tara() -> JsonObject:
    return {
        "tara_metadata": {
            "document_id": "TARA-NVD-UPDATES",
            "version": "1",
            "item_id": "ITEM-NVD-UPDATES",
        },
        "threat_scenarios_and_attack_trees": [
            {
                "threat_scenario_id": "TS-NVD-UPDATES",
                "attack_tree": {
                    "node_id": "LEAF-NVD-UPDATES",
                    "title": "Synthetic on-target vulnerability reference",
                    "target_component": "COMP-APP",
                    "vulnerability_reference": "CVE-2099-0001",
                },
            }
        ],
    }


class NvdUpdateFixtureTests(unittest.TestCase):
    def test_all_synthetic_pairs_match_expected_public_changes(self) -> None:
        names = (
            "no-change",
            "metadata-only",
            "status",
            "cvss",
            "cisa",
            "descriptions",
            "configurations",
            "combined",
        )
        for name in names:
            with self.subTest(pair=name):
                expected = load_json(UPDATE_DIR / name / "expected.json")
                self.assertEqual(expected["fixture_origin"], "synthetic; not actual NVD history")
                change = fixture_change(name)
                update = change["cve_update"]
                self.assertEqual(update["change_class"], expected["change_class"])
                self.assertEqual(update["changed_fields"], expected["changed_fields"])
                self.assertEqual(
                    {entry["field"]: entry["policy"] for entry in update["changes"]},
                    expected["policies"],
                )
                self.assertIsNone(validate_cve_update(change))
                report = evaluate_changes(
                    evaluation_tara(), evaluation_architecture(), {"changes": [change]}
                )
                self.assertEqual(report["summary"]["total"], 1)
                self.assertEqual(
                    report["recommendations"][0]["decision"], expected["final_decision"]
                )
                self.assertEqual(change["source_snapshot"], update["current_source_snapshot"])
                self.assertEqual(
                    set(update["previous_source_snapshot"]),
                    {"snapshot_id", "sha256", "api_timestamp", "api_url"},
                )

    def test_combined_pair_has_complete_ordered_source_evidence(self) -> None:
        change = fixture_change("combined")
        update = change["cve_update"]
        self.assertEqual(update["changed_fields"], FIELDS)
        self.assertEqual([entry["field"] for entry in update["changes"]], FIELDS)
        self.assertEqual(update["changes"][0]["policy"], "record_only")
        self.assertTrue(all(entry["policy"] == "analyst_review" for entry in update["changes"][1:]))
        for entry in update["changes"]:
            self.assertEqual(set(entry), {"field", "operation", "before", "after", "policy"})
            self.assertIn("before", entry)
            self.assertIn("after", entry)
        configuration_difference = update["changes"][-1]
        self.assertEqual(configuration_difference["after"], change["configurations"])
        self.assertEqual(configuration_difference["after"][0]["operator"], "OR")
        self.assertTrue(configuration_difference["after"][0]["negate"])
        criteria = configuration_difference["after"][0]["nodes"][0]["cpe_match"][1]["criteria"]
        self.assertEqual(criteria, "cpe:2.3:a:vendor:product:*:*:*:*:enterprise:*:*:*")
        self.assertIsNotNone(parse_cpe23(criteria))

    def test_action_due_only_cisa_is_completed_at_diff_boundary(self) -> None:
        change = fixture_change("cisa")
        expected_cisa = {
            "exploit_added": None,
            "action_due": "2026-03-01",
            "required_action": None,
            "vulnerability_name": None,
        }
        self.assertEqual(change["cisa"], expected_cisa)
        self.assertEqual(change["cve_update"]["changes"][0]["after"], expected_cisa)

    def test_repeated_comparison_is_byte_identical_and_inputs_immutable(self) -> None:
        previous = load_json(UPDATE_DIR / "combined" / "previous.json")
        current = load_json(UPDATE_DIR / "combined" / "current.json")
        previous_bytes = json.dumps(previous, sort_keys=True).encode()
        current_bytes = json.dumps(current, sort_keys=True).encode()
        arguments = {
            "previous_provenance": provenance("previous", "a" * 64),
            "current_provenance": provenance("current", "b" * 64),
        }
        first = diff_nvd_snapshots(previous, current, **arguments)
        second = diff_nvd_snapshots(previous, current, **arguments)
        self.assertEqual(
            json.dumps(first, indent=2, ensure_ascii=False),
            json.dumps(second, indent=2, ensure_ascii=False),
        )
        self.assertEqual(json.dumps(previous, sort_keys=True).encode(), previous_bytes)
        self.assertEqual(json.dumps(current, sort_keys=True).encode(), current_bytes)


class NvdSnapshotIdentityTests(unittest.TestCase):
    def test_identical_snapshots_allow_equal_or_different_hashes(self) -> None:
        document = make_document()
        for previous_hash, current_hash, raw_differ in (
            ("a" * 64, "A" * 64, False),
            ("a" * 64, "b" * 64, True),
        ):
            with self.subTest(raw_differ=raw_differ):
                change = diff_nvd_snapshots(
                    document,
                    copy.deepcopy(document),
                    previous_provenance=provenance("old", previous_hash),
                    current_provenance=provenance("new", current_hash),
                )
                self.assertEqual(change["cve_update"]["change_class"], "no_monitored_change")
                self.assertEqual(change["cve_update"]["changed_fields"], [])
                self.assertEqual(change["cve_update"]["changes"], [])
                self.assertIs(change["cve_update"]["raw_snapshots_differ"], raw_differ)

    def test_non_metadata_change_does_not_require_last_modified_change(self) -> None:
        change = fixture_change("status")
        entry = change["cve_update"]["changes"][0]
        self.assertEqual(entry["field"], "vulnerability_status")
        self.assertEqual(entry["before"], "Awaiting Analysis")
        self.assertEqual(entry["after"], "Analyzed")

    def test_explicit_pair_order_is_not_determined_by_timestamps(self) -> None:
        previous = make_document()
        current = make_document()
        current["vulnerabilities"][0]["cve"]["lastModified"] = "2025-01-01T00:00:00.000"
        change = diff_nvd_snapshots(
            previous,
            current,
            previous_provenance={
                **provenance("newer-api", "a" * 64),
                "api_timestamp": "2030-01-01T00:00:00.000",
            },
            current_provenance={
                **provenance("older-api", "b" * 64),
                "api_timestamp": "2020-01-01T00:00:00.000",
            },
        )
        entry = change["cve_update"]["changes"][0]
        self.assertEqual(entry["before"], "2026-01-02T00:00:00.000")
        self.assertEqual(entry["after"], "2025-01-01T00:00:00.000")

    def test_ascii_case_normalization_and_pair_identity_errors(self) -> None:
        previous = make_document("cve-2026-0001")
        current = make_document("CvE-2026-0001")
        change = compare(previous, current)
        self.assertEqual(change["cve_id"], "CVE-2026-0001")
        self.assertEqual(change["change_id"], "NVD-CVE-2026-0001")

        invalid_ids = ("CVE-2026-１２３４", "CVE-26-0001", "CVE-2026-123", "XVE-2026-0001")
        for cve_id in invalid_ids:
            with self.subTest(cve_id=cve_id):
                with self.assertRaises(InputError):
                    compare(make_document(cve_id), make_document(cve_id))
        with self.assertRaises(InputError):
            compare(make_document("CVE-2026-0001"), make_document("CVE-2026-0002"))

    def test_complete_single_cve_structure_is_enforced(self) -> None:
        invalid_values = (
            DELETE,
            None,
            {},
            [],
            [{"cve": make_document()["vulnerabilities"][0]["cve"]}, {"cve": {}}],
            [None],
            [{}],
            [{"cve": None}],
        )
        for value in invalid_values:
            with self.subTest(value=value):
                previous = make_document()
                if value is DELETE:
                    del previous["vulnerabilities"]
                else:
                    previous["vulnerabilities"] = value
                with self.assertRaises(InputError):
                    compare(previous, make_document())
        with self.assertRaises(InputError):
            diff_nvd_snapshots(
                [],
                make_document(),
                previous_provenance=provenance("previous", "a" * 64),
                current_provenance=provenance("current", "b" * 64),
            )

    def test_provenance_is_strict_and_uses_source_url_as_api_url(self) -> None:
        valid = provenance("previous", "a" * 64)
        invalid = (
            None,
            {},
            {**valid, "api_url": "https://example.test"},
            {key: value for key, value in valid.items() if key != "source_url"},
            {**valid, "sha256": "x" * 64},
            {**valid, "snapshot_id": ""},
            {**valid, "api_timestamp": None},
        )
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(InputError):
                    diff_nvd_snapshots(
                        make_document(),
                        make_document(),
                        previous_provenance=value,
                        current_provenance=provenance("current", "b" * 64),
                    )
        change = compare(make_document(), make_document())
        self.assertEqual(
            change["cve_update"]["previous_source_snapshot"]["api_url"],
            "https://example.test/nvd/previous",
        )
        self.assertNotIn("source_url", change["cve_update"]["previous_source_snapshot"])


class NvdEquivalenceTests(unittest.TestCase):
    def test_array_order_and_object_order_are_not_changes(self) -> None:
        previous = make_document()
        previous_cve = previous["vulnerabilities"][0]["cve"]
        previous_cve["descriptions"] = [
            {"lang": "en", "value": "one"},
            {"lang": "de", "value": "zwei"},
        ]
        previous_cve["metrics"] = {
            "cvssMetricV31": [metric(), {**metric(), "source": "other", "type": "Secondary"}]
        }
        add_configurations(previous)
        previous_cve["configurations"][0]["nodes"].append(
            copy.deepcopy(previous_cve["configurations"][1]["nodes"][0])
        )
        current = copy.deepcopy(previous)
        current_cve = current["vulnerabilities"][0]["cve"]
        current_cve["descriptions"].reverse()
        current_cve["metrics"]["cvssMetricV31"].reverse()
        current_cve["configurations"].reverse()
        original_first = current_cve["configurations"][1]
        original_first["nodes"].reverse()
        or_node = next(node for node in original_first["nodes"] if node["operator"] == "OR")
        or_node["cpeMatch"].reverse()
        or_node["cpeMatch"][0] = dict(reversed(list(or_node["cpeMatch"][0].items())))
        change = compare(previous, current)
        self.assertEqual(change["cve_update"]["change_class"], "no_monitored_change")

    def test_duplicate_multiplicity_is_significant(self) -> None:
        for field in ("cvss", "descriptions", "configurations"):
            with self.subTest(field=field):
                previous = make_document()
                cve = previous["vulnerabilities"][0]["cve"]
                if field == "cvss":
                    cve["metrics"] = {"cvssMetricV31": [metric()]}
                    current = copy.deepcopy(previous)
                    current["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"].append(metric())
                elif field == "descriptions":
                    current = copy.deepcopy(previous)
                    current["vulnerabilities"][0]["cve"]["descriptions"].append(
                        {"lang": "en", "value": "Synthetic description."}
                    )
                else:
                    add_configurations(previous)
                    current = copy.deepcopy(previous)
                    rules = current["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"]
                    rules.append(copy.deepcopy(rules[0]))
                change = compare(previous, current)
                self.assertEqual(change["cve_update"]["changed_fields"], [field])

    def test_nullable_views_and_empty_configuration_operations(self) -> None:
        for field in ("cvss", "cisa"):
            for direction in ("added", "removed", "modified"):
                with self.subTest(field=field, direction=direction):
                    previous = make_document()
                    current = make_document()
                    if field == "cvss":
                        previous["vulnerabilities"][0]["cve"]["metrics"] = {"cvssMetricV31": []}
                        current["vulnerabilities"][0]["cve"]["metrics"] = {"cvssMetricV31": [metric()]}
                        if direction == "removed":
                            previous, current = current, previous
                        elif direction == "modified":
                            previous["vulnerabilities"][0]["cve"]["metrics"] = {
                                "cvssMetricV31": [metric(), metric()]
                            }
                    else:
                        current["vulnerabilities"][0]["cve"]["cisaActionDue"] = "2026-04-01"
                        if direction == "removed":
                            previous, current = current, previous
                        elif direction == "modified":
                            previous["vulnerabilities"][0]["cve"]["cisaExploitAdd"] = "2026-01-01"
                    change = compare(previous, current)
                    self.assertEqual(change["cve_update"]["changes"][0]["operation"], direction)

        previous = make_document()
        current = make_document()
        add_configurations(current)
        change = compare(previous, current)
        entry = change["cve_update"]["changes"][0]
        self.assertEqual(entry["field"], "configurations")
        self.assertEqual(entry["operation"], "modified")
        self.assertEqual(entry["before"], [])

        for direction in ("entry_added", "entry_removed"):
            with self.subTest(field="cvss", direction=direction):
                previous = make_document()
                current = make_document()
                previous["vulnerabilities"][0]["cve"]["metrics"] = {"cvssMetricV31": [metric()]}
                current["vulnerabilities"][0]["cve"]["metrics"] = {
                    "cvssMetricV31": [metric(), {**metric(), "source": "secondary"}]
                }
                if direction == "entry_removed":
                    previous, current = current, previous
                entry = compare(previous, current)["cve_update"]["changes"][0]
                self.assertEqual(entry["operation"], "modified")

    def test_json_number_lexical_form_does_not_create_a_difference(self) -> None:
        previous = make_document()
        current = make_document()
        previous["vulnerabilities"][0]["cve"]["metrics"] = {"cvssMetricV31": [metric()]}
        current["vulnerabilities"][0]["cve"]["metrics"] = {"cvssMetricV31": [metric()]}
        previous["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = 1
        current["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = 1.0
        self.assertEqual(compare(previous, current)["cve_update"]["change_class"], "no_monitored_change")

    def test_ssvc_and_other_out_of_scope_metrics_are_ignored(self) -> None:
        previous = make_document()
        previous["vulnerabilities"][0]["cve"]["metrics"] = {"ssvcV203": {"exploitation": "none"}}
        current = copy.deepcopy(previous)
        current["vulnerabilities"][0]["cve"]["metrics"]["ssvcV203"]["exploitation"] = "active"
        current["vulnerabilities"][0]["cve"]["metrics"]["otherExtension"] = {"anything": []}
        self.assertEqual(compare(previous, current)["cve_update"]["change_class"], "no_monitored_change")


class NvdFieldDetectionTests(unittest.TestCase):
    def test_vulnerability_status_added_removed_and_workflow_transitions(self) -> None:
        transitions = (
            (None, "Awaiting Analysis", "added"),
            ("Awaiting Analysis", "Analyzed", "modified"),
            ("Analyzed", "Undergoing Analysis", "modified"),
            ("Rejected", "Analyzed", "modified"),
            ("Analyzed", "Rejected", "modified"),
            ("Analyzed", None, "removed"),
        )
        for before, after, operation in transitions:
            with self.subTest(before=before, after=after):
                previous = make_document()
                current = make_document()
                for document, value in ((previous, before), (current, after)):
                    cve = document["vulnerabilities"][0]["cve"]
                    if value is None:
                        del cve["vulnStatus"]
                    else:
                        cve["vulnStatus"] = value
                entry = compare(previous, current)["cve_update"]["changes"][0]
                self.assertEqual(entry["field"], "vulnerability_status")
                self.assertEqual(entry["operation"], operation)
                self.assertEqual(entry["policy"], "analyst_review")

    def test_every_cvss_version_and_complete_metric_fields_are_compared(self) -> None:
        sources = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
        mutations = (
            (("source",), "other@example.test"),
            (("type",), "Secondary"),
            (("cvssData", "vectorString"), "changed"),
            (("cvssData", "baseScore"), 1.0),
            (("cvssData", "baseSeverity"), "LOW"),
            (("exploitabilityScore",), 0.1),
            (("impactScore",), 0.2),
            (("versionSpecificAuxiliary",), "changed"),
        )
        for source in sources:
            for path, value in mutations:
                with self.subTest(source=source, path=path):
                    previous = make_document()
                    current = make_document()
                    previous["vulnerabilities"][0]["cve"]["metrics"] = {source: [metric()]}
                    current["vulnerabilities"][0]["cve"]["metrics"] = {source: [metric()]}
                    alter(current, ("vulnerabilities", 0, "cve", "metrics", source, 0, *path), value)
                    self.assertEqual(compare(previous, current)["cve_update"]["changed_fields"], ["cvss"])

    def test_primary_and_secondary_cvss_entries_remain_distinct(self) -> None:
        previous = make_document()
        previous["vulnerabilities"][0]["cve"]["metrics"] = {
            "cvssMetricV31": [metric(), {**metric(), "source": "secondary", "type": "Secondary"}]
        }
        current = copy.deepcopy(previous)
        current["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][1]["source"] = "changed"
        entry = compare(previous, current)["cve_update"]["changes"][0]
        self.assertEqual(entry["field"], "cvss")
        self.assertEqual(len(entry["after"]["v31"]), 2)

    def test_each_cisa_field_addition_removal_and_modification(self) -> None:
        raw_fields = ("cisaExploitAdd", "cisaActionDue", "cisaRequiredAction", "cisaVulnerabilityName")
        for raw_field in raw_fields:
            for operation in ("added", "removed", "modified"):
                with self.subTest(field=raw_field, operation=operation):
                    previous = make_document()
                    current = make_document()
                    previous_cve = previous["vulnerabilities"][0]["cve"]
                    current_cve = current["vulnerabilities"][0]["cve"]
                    if operation == "added":
                        current_cve[raw_field] = "new"
                    elif operation == "removed":
                        previous_cve[raw_field] = "old"
                    else:
                        previous_cve[raw_field] = "old"
                        current_cve[raw_field] = "new"
                    change = compare(previous, current)
                    entry = change["cve_update"]["changes"][0]
                    self.assertEqual(entry["field"], "cisa")
                    self.assertEqual(entry["operation"], operation)
                    self.assertEqual(entry["policy"], "analyst_review")
                    if operation == "removed":
                        self.assertNotIn("cisa", change)
                    else:
                        self.assertEqual(change["cisa"], entry["after"])

    def test_english_description_addition_removal_modification_and_exact_strings(self) -> None:
        for operation in ("added", "removed", "modified"):
            with self.subTest(operation=operation):
                previous = make_document()
                current = make_document()
                previous["vulnerabilities"][0]["cve"]["descriptions"] = []
                current["vulnerabilities"][0]["cve"]["descriptions"] = []
                if operation == "added":
                    current["vulnerabilities"][0]["cve"]["descriptions"] = [{"lang": "en", "value": "new"}]
                elif operation == "removed":
                    previous["vulnerabilities"][0]["cve"]["descriptions"] = [{"lang": "en", "value": "old"}]
                else:
                    previous["vulnerabilities"][0]["cve"]["descriptions"] = [{"lang": "en", "value": "old"}]
                    current["vulnerabilities"][0]["cve"]["descriptions"] = [{"lang": "en", "value": "new"}]
                entry = compare(previous, current)["cve_update"]["changes"][0]
                self.assertEqual(entry["field"], "descriptions")
                self.assertEqual(entry["operation"], "modified")

        for before, after in (("same text", "same  text"), ("café", "cafe\u0301")):
            with self.subTest(before=before, after=after):
                previous = make_document()
                current = make_document()
                previous["vulnerabilities"][0]["cve"]["descriptions"] = [{"lang": "en", "value": before}]
                current["vulnerabilities"][0]["cve"]["descriptions"] = [{"lang": "en", "value": after}]
                self.assertEqual(compare(previous, current)["cve_update"]["changed_fields"], ["descriptions"])

    def test_description_language_only_change_is_detected(self) -> None:
        previous = make_document()
        current = copy.deepcopy(previous)
        current["vulnerabilities"][0]["cve"]["descriptions"] = [
            {"lang": "de", "value": "Synthetic description."}
        ]
        change = compare(previous, current)
        self.assertEqual(change["cve_update"]["changed_fields"], ["descriptions"])
        self.assertEqual(
            change["cve_update"]["changes"][0]["after"],
            [{"lang": "de", "value": "Synthetic description."}],
        )

    def test_non_english_multilanguage_and_duplicate_descriptions(self) -> None:
        previous = fixture_change("descriptions")
        entry = previous["cve_update"]["changes"][0]
        self.assertEqual(entry["before"][1], {"lang": "de", "value": "Ursprünglicher Text."})
        self.assertEqual(entry["after"][0], {"lang": "de", "value": "Geänderter Text."})

        base = make_document()
        base["vulnerabilities"][0]["cve"]["descriptions"] = [{"lang": "fr", "value": "même"}]
        duplicate = copy.deepcopy(base)
        duplicate["vulnerabilities"][0]["cve"]["descriptions"].append({"lang": "fr", "value": "même"})
        self.assertEqual(compare(base, duplicate)["cve_update"]["changed_fields"], ["descriptions"])

    def test_configuration_content_fields_and_rule_addition_removal(self) -> None:
        mutations = (
            ("criteria", ("configurations", 0, "nodes", 0, "cpeMatch", 0, "criteria"), "cpe:2.3:a:vendor:changed:*:*:*:*:*:*:*:*"),
            ("start including", ("configurations", 0, "nodes", 0, "cpeMatch", 0, "versionStartIncluding"), "1.1"),
            ("end including", ("configurations", 0, "nodes", 0, "cpeMatch", 0, "versionEndIncluding"), "3.9"),
            ("start excluding", ("configurations", 0, "nodes", 0, "cpeMatch", 0, "versionStartExcluding"), "1.1"),
            ("end excluding", ("configurations", 0, "nodes", 0, "cpeMatch", 0, "versionEndExcluding"), "3.9"),
            ("vulnerable", ("configurations", 0, "nodes", 0, "cpeMatch", 0, "vulnerable"), False),
            ("match identity", ("configurations", 0, "nodes", 0, "cpeMatch", 0, "matchCriteriaId"), "EEEEEEEE-EEEE-4EEE-8EEE-EEEEEEEEEEEE"),
            ("configuration operator", ("configurations", 0, "operator"), "OR"),
            ("node operator", ("configurations", 0, "nodes", 0, "operator"), "AND"),
            ("configuration negation", ("configurations", 0, "negate"), True),
            ("node negation", ("configurations", 0, "nodes", 0, "negate"), True),
        )
        for name, path, value in mutations:
            with self.subTest(change=name):
                previous = make_document()
                add_configurations(previous)
                current = copy.deepcopy(previous)
                alter(current, ("vulnerabilities", 0, "cve", *path), value)
                self.assertEqual(compare(previous, current)["cve_update"]["changed_fields"], ["configurations"])

        for name, rule_index, operation in (
            ("platform removal", 1, "removed"),
            ("vulnerable removal", 0, "removed"),
            ("platform addition", 1, "added"),
            ("vulnerable addition", 0, "added"),
        ):
            with self.subTest(change=name):
                previous = make_document()
                add_configurations(previous)
                current = copy.deepcopy(previous)
                rules = current["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"]
                if operation == "removed":
                    del rules[rule_index]
                else:
                    added = copy.deepcopy(rules[rule_index])
                    added["matchCriteriaId"] = "EEEEEEEE-EEEE-4EEE-8EEE-EEEEEEEEEEEE"
                    rules.append(added)
                self.assertEqual(compare(previous, current)["cve_update"]["changed_fields"], ["configurations"])

    def test_absent_configuration_operator_is_distinct_from_supplied_operator(self) -> None:
        previous = make_document()
        add_configurations(previous)
        current = copy.deepcopy(previous)
        current["vulnerabilities"][0]["cve"]["configurations"][1]["operator"] = "AND"
        self.assertEqual(compare(previous, current)["cve_update"]["changed_fields"], ["configurations"])

    def test_configuration_source_and_equivalence_views_are_distinct(self) -> None:
        previous = make_document()
        add_configurations(previous)
        current = copy.deepcopy(previous)
        current["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["matchCriteriaId"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        self.assertEqual(compare(previous, current)["cve_update"]["change_class"], "no_monitored_change")

        change = fixture_change("configurations")
        entry = change["cve_update"]["changes"][0]
        rule = entry["after"][0]["nodes"][0]["cpe_match"][0]
        self.assertEqual(rule["match_criteria_id"], "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB")
        self.assertNotIn("version_start_including", rule)
        self.assertEqual(rule["cpe_index"], 0)
        self.assertEqual(entry["after"], change["configurations"])


class NvdRawValidationTests(unittest.TestCase):
    def test_metadata_metrics_cisa_and_description_container_errors(self) -> None:
        cases = []
        for value in (DELETE, None, "", 1):
            cases.append((f"lastModified={value}", ("lastModified",), value))
        for value in (None, 1, []):
            cases.append((f"vulnStatus={value}", ("vulnStatus",), value))
        for value in (None, [], "bad"):
            cases.append((f"metrics={value}", ("metrics",), value))
        for source in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            cases.append((f"{source}=object", ("metrics", source), {}))
            cases.append((f"{source}=scalar entry", ("metrics", source), [None]))
        for source in ("cisaExploitAdd", "cisaActionDue", "cisaRequiredAction", "cisaVulnerabilityName"):
            cases.append((f"{source}=null", (source,), None))
            cases.append((f"{source}=number", (source,), 1))
        for value in (DELETE, None, {}, [None], [{"lang": 1, "value": "x"}], [{"lang": "en", "value": None}]):
            cases.append((f"descriptions={value}", ("descriptions",), value))
        for name, path, value in cases:
            with self.subTest(case=name):
                previous = make_document()
                if len(path) > 1 and path[0] == "metrics":
                    previous["vulnerabilities"][0]["cve"]["metrics"] = {}
                alter(previous, ("vulnerabilities", 0, "cve", *path), value)
                with self.assertRaises(InputError):
                    compare(previous, make_document())

    def test_current_side_raw_validation_errors_are_rejected(self) -> None:
        cases = (
            (("lastModified",), DELETE),
            (("metrics",), []),
            (("cisaActionDue",), None),
            (("descriptions",), DELETE),
            (("configurations",), [None]),
        )
        for path, value in cases:
            with self.subTest(path=path):
                current = make_document()
                alter(current, ("vulnerabilities", 0, "cve", *path), value)
                with self.assertRaises(InputError):
                    compare(make_document(), current)

    def test_nonfinite_numbers_are_rejected_by_the_public_api(self) -> None:
        for side in ("previous", "current"):
            for value in (float("nan"), float("inf"), float("-inf"), float("1e400")):
                with self.subTest(side=side, value=value):
                    previous = make_document()
                    current = make_document()
                    document = previous if side == "previous" else current
                    document["vulnerabilities"][0]["cve"]["metrics"] = {
                        "cvssMetricV31": [{"cvssData": {"baseScore": value}}]
                    }
                    with self.assertRaisesRegex(InputError, "non-finite JSON number"):
                        compare(previous, current)

    def test_configuration_errors_are_not_stringified_or_dropped(self) -> None:
        cases = (
            (("configurations",), None),
            (("configurations",), [None]),
            (("configurations", 0, "nodes"), []),
            (("configurations", 0, "nodes", 0, "children"), []),
            (("configurations", 0, "operator"), "XOR"),
            (("configurations", 0, "negate"), 1),
            (("configurations", 0, "nodes", 0, "operator"), None),
            (("configurations", 0, "nodes", 0, "cpeMatch"), []),
            (("configurations", 0, "nodes", 0, "cpeMatch", 0, "vulnerable"), "true"),
            (("configurations", 0, "nodes", 0, "cpeMatch", 0, "criteria"), None),
            (("configurations", 0, "nodes", 0, "cpeMatch", 0, "matchCriteriaId"), "not-a-uuid"),
            (("configurations", 0, "nodes", 0, "cpeMatch", 0, "versionStartIncluding"), 1),
        )
        for path, value in cases:
            with self.subTest(path=path):
                previous = make_document()
                add_configurations(previous)
                alter(previous, ("vulnerabilities", 0, "cve", *path), value)
                with self.assertRaises(InputError):
                    compare(previous, make_document())

    def test_malformed_cpe_string_remains_a_comparison_value(self) -> None:
        previous = make_document()
        add_configurations(previous)
        previous["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] = "not-a-cpe"
        change = compare(previous, copy.deepcopy(previous))
        self.assertEqual(change["configurations"][0]["nodes"][0]["cpe_match"][0]["criteria"], "not-a-cpe")

    def test_equal_hashes_with_monitored_changes_are_rejected(self) -> None:
        previous = make_document()
        current = make_document()
        current["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
        with self.assertRaises(InputError):
            diff_nvd_snapshots(
                previous,
                current,
                previous_provenance=provenance("previous", "a" * 64),
                current_provenance=provenance("current", "A" * 64),
            )

    def test_metadata_only_change_with_equal_hashes_is_rejected(self) -> None:
        previous = make_document()
        current = copy.deepcopy(previous)
        current["vulnerabilities"][0]["cve"]["lastModified"] = "2026-02-01T00:00:00.000"
        with self.assertRaisesRegex(InputError, "Equal snapshot SHA-256"):
            diff_nvd_snapshots(
                previous,
                current,
                previous_provenance=provenance("previous", "a" * 64),
                current_provenance=provenance("current", "A" * 64),
            )


class ClosedCveUpdateValidationTests(unittest.TestCase):
    def valid_change(self, field: str = "vulnerability_status") -> JsonObject:
        fixture = {
            "last_modified": "metadata-only",
            "vulnerability_status": "status",
            "cvss": "cvss",
            "cisa": "cisa",
            "descriptions": "descriptions",
            "configurations": "configurations",
        }[field]
        return fixture_change(fixture)

    def assert_invalid(self, change: JsonObject) -> None:
        with self.assertRaises(InputError):
            validate_cve_update(change)

    def test_equal_nan_before_and_after_is_rejected_with_exact_path(self) -> None:
        invalid = self.valid_change("cvss")
        entry = invalid["cve_update"]["changes"][0]
        entry["before"] = {"v31": [{"cvssData": {"baseScore": float("nan")}}]}
        entry["after"] = copy.deepcopy(entry["before"])
        with self.assertRaises(InputError) as raised:
            validate_cve_update(invalid)
        self.assertEqual(
            str(raised.exception),
            "Change.cve_update.changes[0].before.v31[0].cvssData.baseScore "
            "contains a non-finite JSON number",
        )

    def test_equal_hashes_hit_change_class_guards_directly(self) -> None:
        for field, change_class in (
            ("last_modified", "metadata_only"),
            ("vulnerability_status", "content_updated"),
        ):
            with self.subTest(change_class=change_class):
                invalid = self.valid_change(field)
                update = invalid["cve_update"]
                update["previous_source_snapshot"]["sha256"] = "a" * 64
                update["current_source_snapshot"]["sha256"] = "a" * 64
                invalid["source_snapshot"]["sha256"] = "a" * 64
                update["raw_snapshots_differ"] = False
                with self.assertRaisesRegex(
                    InputError, f"^{change_class} requires different raw hashes$"
                ):
                    validate_cve_update(invalid)

    def test_only_nvd_configuration_vulnerabilities_may_carry_update(self) -> None:
        change = make_document()
        self.assertIsNone(validate_cve_update(change))
        valid = self.valid_change()
        for name, mutate in (
            ("source", lambda item: item.update(source="Other")),
            ("type", lambda item: item.update(type="component_change")),
            ("legacy", lambda item: item.update(affected_cpes=["cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"])),
            ("no configurations", lambda item: item.pop("configurations")),
        ):
            with self.subTest(case=name):
                invalid = copy.deepcopy(valid)
                mutate(invalid)
                self.assert_invalid(invalid)

    def test_configurations_and_legacy_applicability_cannot_be_mixed(self) -> None:
        invalid = self.valid_change("configurations")
        self.assertIn("configurations", invalid)
        invalid["affected_cpes"] = ["cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"]
        with self.assertRaisesRegex(InputError, "mixed with legacy"):
            validate_cve_update(invalid)
        self.assertIn("configurations", invalid)

    def test_closed_update_and_snapshot_keys_types_and_classes(self) -> None:
        valid = self.valid_change()
        for name, mutate in (
            ("unknown update key", lambda item: item["cve_update"].update(extra=True)),
            ("missing update key", lambda item: item["cve_update"].pop("schema_version")),
            ("schema", lambda item: item["cve_update"].update(schema_version="2.0")),
            ("class", lambda item: item["cve_update"].update(change_class="unknown")),
            ("unhashable class", lambda item: item["cve_update"].update(change_class=[])),
            ("raw type", lambda item: item["cve_update"].update(raw_snapshots_differ=1)),
            ("fields type", lambda item: item["cve_update"].update(changed_fields={})),
            ("entries type", lambda item: item["cve_update"].update(changes={})),
            ("snapshot extra", lambda item: item["cve_update"]["current_source_snapshot"].update(extra="x")),
            ("snapshot missing", lambda item: item["cve_update"]["previous_source_snapshot"].pop("api_url")),
            ("snapshot empty", lambda item: item["cve_update"]["previous_source_snapshot"].update(snapshot_id="")),
            ("snapshot hash", lambda item: item["cve_update"]["previous_source_snapshot"].update(sha256="z" * 64)),
            ("top-level provenance", lambda item: item["source_snapshot"].update(snapshot_id="different")),
            ("raw inconsistency", lambda item: item["cve_update"].update(raw_snapshots_differ=False)),
        ):
            with self.subTest(case=name):
                invalid = copy.deepcopy(valid)
                mutate(invalid)
                self.assert_invalid(invalid)

        for change_class in ("no_monitored_change", "metadata_only"):
            with self.subTest(wrong_class=change_class):
                invalid = copy.deepcopy(valid)
                invalid["cve_update"]["change_class"] = change_class
                self.assert_invalid(invalid)
        invalid = self.valid_change("last_modified")
        invalid["cve_update"]["change_class"] = "content_updated"
        self.assert_invalid(invalid)

    def test_changed_fields_and_entries_are_closed_and_canonically_ordered(self) -> None:
        combined = fixture_change("combined")
        mutations = []
        mutations.append(("duplicate fields", lambda item: item["cve_update"]["changed_fields"].insert(1, "last_modified")))
        mutations.append(("missing field", lambda item: item["cve_update"]["changed_fields"].pop(0)))
        mutations.append(("unknown field", lambda item: item["cve_update"]["changed_fields"].append("extra")))
        mutations.append(("missing entry", lambda item: item["cve_update"]["changes"].pop(0)))
        mutations.append(("extra entry", lambda item: item["cve_update"]["changes"].append(copy.deepcopy(item["cve_update"]["changes"][0]))))
        mutations.append(("entry keys", lambda item: item["cve_update"]["changes"][0].update(extra=True)))

        def reorder(item: JsonObject) -> None:
            item["cve_update"]["changed_fields"][0:2] = item["cve_update"]["changed_fields"][0:2][::-1]
            item["cve_update"]["changes"][0:2] = item["cve_update"]["changes"][0:2][::-1]

        mutations.append(("reordered", reorder))
        for name, mutate in mutations:
            with self.subTest(case=name):
                invalid = copy.deepcopy(combined)
                mutate(invalid)
                self.assert_invalid(invalid)

        unchanged = fixture_change("no-change")
        unchanged["cve_update"]["changed_fields"] = ["last_modified"]
        unchanged["cve_update"]["changes"] = [
            {
                "field": "last_modified",
                "operation": "modified",
                "before": unchanged["last_modified"],
                "after": unchanged["last_modified"],
                "policy": "record_only",
            }
        ]
        unchanged["cve_update"]["change_class"] = "metadata_only"
        self.assert_invalid(unchanged)

    def test_modified_equivalence_and_operation_policy_matrix(self) -> None:
        for field in FIELDS:
            with self.subTest(field=field, case="equivalent modified"):
                invalid = self.valid_change(field)
                entry = invalid["cve_update"]["changes"][0]
                entry["before"] = copy.deepcopy(entry["after"])
                entry["operation"] = "modified"
                self.assert_invalid(invalid)
            with self.subTest(field=field, case="wrong policy"):
                invalid = self.valid_change(field)
                invalid["cve_update"]["changes"][0]["policy"] = "record_only" if field != "last_modified" else "analyst_review"
                self.assert_invalid(invalid)

        for field in ("last_modified", "descriptions", "configurations"):
            for operation in ("added", "removed"):
                with self.subTest(field=field, operation=operation):
                    invalid = self.valid_change(field)
                    invalid["cve_update"]["changes"][0]["operation"] = operation
                    self.assert_invalid(invalid)

        invalid = self.valid_change("cvss")
        invalid["cve_update"]["changes"][0]["operation"] = "modified"
        self.assert_invalid(invalid)

        invalid = self.valid_change("cvss")
        invalid["cve_update"]["changes"][0]["operation"] = []
        self.assert_invalid(invalid)

    def test_closed_before_after_shapes_for_every_field(self) -> None:
        bad_values = {
            "last_modified": "",
            "vulnerability_status": 1,
            "cvss": [],
            "cisa": {},
            "descriptions": None,
            "configurations": {},
        }
        for field, bad_value in bad_values.items():
            with self.subTest(field=field):
                invalid = self.valid_change(field)
                invalid["cve_update"]["changes"][0]["before"] = bad_value
                self.assert_invalid(invalid)

        shape_cases = (
            ("cvss missing array", "cvss", {"v40": [], "v31": [], "v30": []}),
            ("cvss nonarray", "cvss", {"v40": {}, "v31": [], "v30": [], "v2": []}),
            ("cvss scalar entry", "cvss", {"v40": [None], "v31": [], "v30": [], "v2": []}),
            ("cisa all null", "cisa", {"exploit_added": None, "action_due": None, "required_action": None, "vulnerability_name": None}),
            ("cisa number", "cisa", {"exploit_added": 1, "action_due": None, "required_action": None, "vulnerability_name": None}),
            ("description extra", "descriptions", [{"lang": "en", "value": "x", "extra": True}]),
            ("description number", "descriptions", [{"lang": "en", "value": 1}]),
        )
        for name, field, value in shape_cases:
            with self.subTest(case=name):
                invalid = self.valid_change(field)
                invalid["cve_update"]["changes"][0]["after"] = value
                if field in ("cvss", "cisa"):
                    invalid["cve_update"]["changes"][0]["operation"] = "modified"
                    if field == "cisa":
                        invalid["cisa"] = value
                self.assert_invalid(invalid)

    def test_all_empty_cvss_is_invalid_in_added_removed_and_both_modified_directions(self) -> None:
        empty = {"v40": [], "v31": [], "v30": [], "v2": []}
        populated = {"v40": [], "v31": [metric()], "v30": [], "v2": []}
        cases = (
            ("added", None, empty),
            ("removed", empty, None),
            ("modified-forward", populated, empty),
            ("modified-reverse", empty, populated),
            ("modified-null-forward", None, empty),
            ("modified-null-reverse", empty, None),
        )
        for name, before, after in cases:
            with self.subTest(case=name):
                change = self.valid_change("cvss")
                entry = change["cve_update"]["changes"][0]
                entry["before"] = copy.deepcopy(before)
                entry["after"] = copy.deepcopy(after)
                entry["operation"] = "modified" if name.startswith("modified") else name
                self.assert_invalid(change)

    def test_after_current_and_top_level_cisa_consistency(self) -> None:
        for field, top_level in (
            ("last_modified", "last_modified"),
            ("vulnerability_status", "vulnerability_status"),
            ("cisa", "cisa"),
            ("configurations", "configurations"),
        ):
            with self.subTest(field=field):
                invalid = self.valid_change(field)
                invalid[top_level] = copy.deepcopy(invalid[top_level])
                if field == "configurations":
                    invalid[top_level][0]["config_index"] = 9
                elif field == "cisa":
                    invalid[top_level]["action_due"] = "different"
                else:
                    invalid[top_level] = "different"
                self.assert_invalid(invalid)

        removed = compare(
            {**make_document(), "vulnerabilities": [{"cve": {**make_document()["vulnerabilities"][0]["cve"], "cisaActionDue": "2026-01-01"}}]},
            make_document(),
        )
        removed["cisa"] = copy.deepcopy(removed["cve_update"]["changes"][0]["before"])
        self.assert_invalid(removed)

        missing = self.valid_change("cisa")
        del missing["cisa"]
        self.assert_invalid(missing)

        no_cisa_difference = self.valid_change("vulnerability_status")
        no_cisa_difference["cisa"] = None
        self.assert_invalid(no_cisa_difference)

    def test_source_configuration_view_shape_is_closed(self) -> None:
        cases = (
            (("configurations", 0, "config_index"), 4),
            (("configurations", 0, "negate"), 1),
            (("configurations", 0, "operator"), "XOR"),
            (("configurations", 0, "nodes", 0, "node_index"), 4),
            (("configurations", 0, "nodes", 0, "cpe_match", 0, "cpe_index"), 4),
            (("configurations", 0, "nodes", 0, "cpe_match", 0, "match_criteria_id"), "bad"),
            (("configurations", 0, "nodes", 0, "cpe_match", 0, "version_start_including"), None),
        )
        for path, value in cases:
            with self.subTest(path=path):
                invalid = self.valid_change("configurations")
                alter(invalid, path, value)
                self.assert_invalid(invalid)
        invalid = self.valid_change("configurations")
        invalid["configurations"][0]["extra"] = True
        self.assert_invalid(invalid)


class NvdDiffCommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.directory = Path(self.temporary_directory.name)

    def make_case(
        self, name: str, previous: JsonObject | None = None, current: JsonObject | None = None
    ) -> dict[str, Path]:
        root = self.directory / name
        root.mkdir(parents=True)
        previous = previous or make_document()
        current = current or make_document()
        current = copy.deepcopy(current)
        current["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
        paths = {
            "previous": root / "raw" / "previous.json",
            "current": root / "raw" / "current.json",
            "previous_manifest": root / "previous-manifest.json",
            "current_manifest": root / "current-manifest.json",
            "output": root / "output" / "changes.json",
        }
        for key, document in (("previous", previous), ("current", current)):
            path = paths[key]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            cve = document["vulnerabilities"][0]["cve"]
            record = {
                "file": f"raw/{path.name}",
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "source_url": f"https://example.test/{name}/{key}",
                "api_timestamp": "2026-01-03T00:00:00.000",
                "cve_id": cve["id"],
                "last_modified": cve["lastModified"],
            }
            paths[f"{key}_manifest"].write_text(
                json.dumps({"dataset_id": f"dataset-{key}", "records": [record]}),
                encoding="utf-8",
            )
        return paths

    def arguments(self, paths: dict[str, Path], output: Path | None = None) -> list[str]:
        return [
            "--previous",
            str(paths["previous"]),
            "--previous-manifest",
            str(paths["previous_manifest"]),
            "--current",
            str(paths["current"]),
            "--current-manifest",
            str(paths["current_manifest"]),
            "--output",
            str(output or paths["output"]),
        ]

    def run_main(self, paths: dict[str, Path], output: Path | None = None) -> tuple[int, str]:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = nvd_diff_main(self.arguments(paths, output))
        return status, stderr.getvalue()

    def test_real_cli_verifies_manifests_and_writes_change_document(self) -> None:
        paths = self.make_case("real-cli")
        environment = dict(os.environ)
        pythonpath = str(MAINTENANCE_DIR / "src")
        if environment.get("PYTHONPATH"):
            pythonpath += os.pathsep + environment["PYTHONPATH"]
        environment["PYTHONPATH"] = pythonpath
        result = subprocess.run(
            [sys.executable, "-m", "tara_maintenance.nvd_update", *self.arguments(paths)],
            cwd="/",
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        converted = load_json(paths["output"])
        self.assertEqual(len(converted["changes"]), 1)
        self.assertEqual(converted["changes"][0]["cve_update"]["changed_fields"], ["vulnerability_status"])
        self.assertEqual(
            converted["changes"][0]["source_snapshot"]["snapshot_id"],
            "dataset-current/raw/current.json",
        )

    def test_one_manifest_can_supply_both_records_regardless_of_record_order(self) -> None:
        paths = self.make_case("record-order")
        previous_manifest = load_json(paths["previous_manifest"])
        current_manifest = load_json(paths["current_manifest"])
        manifest = {
            "dataset_id": "shared-record-order",
            "records": [previous_manifest["records"][0], current_manifest["records"][0]],
        }
        paths["previous_manifest"].write_text(json.dumps(manifest), encoding="utf-8")
        paths["current_manifest"] = paths["previous_manifest"]
        first_status, first_error = self.run_main(paths)
        self.assertEqual(first_status, 0, first_error)
        first = paths["output"].read_bytes()

        manifest["records"].reverse()
        paths["previous_manifest"].write_text(json.dumps(manifest), encoding="utf-8")
        reversed_output = self.directory / "reversed-record-order.json"
        second_status, second_error = self.run_main(paths, reversed_output)
        self.assertEqual(second_status, 0, second_error)
        self.assertEqual(first, reversed_output.read_bytes())

    def test_unmatched_duplicate_ambiguous_and_invalid_manifests_create_no_output(self) -> None:
        for name in ("unmatched", "duplicate", "ambiguous"):
            paths = self.make_case(name)
            manifest = load_json(paths["previous_manifest"])
            record = manifest["records"][0]
            if name == "unmatched":
                record["file"] = "raw/other.json"
            elif name == "duplicate":
                manifest["records"].append(copy.deepcopy(record))
            else:
                ambiguous = copy.deepcopy(record)
                ambiguous["file"] = "./raw/previous.json"
                manifest["records"].append(ambiguous)
            paths["previous_manifest"].write_text(json.dumps(manifest), encoding="utf-8")
            status, error = self.run_main(paths)
            self.assertEqual(status, 2)
            self.assertIn(name if name != "unmatched" else "no manifest record", error)
            self.assertFalse(paths["output"].exists())

        invalid_roots = ([], {}, {"dataset_id": "x", "records": {}}, {"dataset_id": "", "records": []})
        for index, root in enumerate(invalid_roots):
            with self.subTest(root=root):
                paths = self.make_case(f"invalid-root-{index}")
                paths["previous_manifest"].write_text(json.dumps(root), encoding="utf-8")
                status, _ = self.run_main(paths)
                self.assertEqual(status, 2)
                self.assertFalse(paths["output"].exists())

    def test_invalid_manifest_record_fields_create_no_output(self) -> None:
        mutations = (
            ("sha", "sha256", "bad"),
            ("source", "source_url", ""),
            ("timestamp", "api_timestamp", None),
            ("cve type", "cve_id", 1),
            ("modified type", "last_modified", None),
            ("file", "file", ""),
        )
        for name, field, value in mutations:
            with self.subTest(field=name):
                paths = self.make_case(f"invalid-{name.replace(' ', '-')}")
                manifest = load_json(paths["previous_manifest"])
                manifest["records"][0][field] = value
                paths["previous_manifest"].write_text(json.dumps(manifest), encoding="utf-8")
                status, _ = self.run_main(paths)
                self.assertEqual(status, 2)
                self.assertFalse(paths["output"].exists())

    def test_manifest_lowercase_cve_id_is_accepted(self) -> None:
        paths = self.make_case("lowercase-manifest-cve")
        for key in ("previous_manifest", "current_manifest"):
            manifest = load_json(paths[key])
            manifest["records"][0]["cve_id"] = "cve-2026-0001"
            paths[key].write_text(json.dumps(manifest), encoding="utf-8")
        status, error = self.run_main(paths)
        self.assertEqual(status, 0, error)
        self.assertEqual(load_json(paths["output"])["changes"][0]["cve_id"], "CVE-2026-0001")

    def test_manifest_cve_id_last_modified_and_raw_hash_mismatches(self) -> None:
        for field, value in (
            ("cve_id", "CVE-2026-9999"),
            ("last_modified", "1999-01-01T00:00:00.000"),
            ("sha256", "0" * 64),
        ):
            with self.subTest(field=field):
                paths = self.make_case(f"mismatch-{field.replace('_', '-')}")
                manifest = load_json(paths["previous_manifest"])
                manifest["records"][0][field] = value
                paths["previous_manifest"].write_text(json.dumps(manifest), encoding="utf-8")
                status, _ = self.run_main(paths)
                self.assertEqual(status, 2)
                self.assertFalse(paths["output"].exists())

    def test_output_collisions_with_every_input_and_manifest_create_no_writes(self) -> None:
        for target in ("previous", "previous_manifest", "current", "current_manifest"):
            with self.subTest(target=target):
                paths = self.make_case(f"collision-{target.replace('_', '-')}")
                before = paths[target].read_bytes()
                status, error = self.run_main(paths, paths[target])
                self.assertEqual(status, 2)
                self.assertIn("collides", error)
                self.assertEqual(paths[target].read_bytes(), before)
                self.assertFalse(paths["output"].exists())

    def test_nonfinite_and_overflowing_raw_numbers_create_no_output(self) -> None:
        for index, token in enumerate(("NaN", "Infinity", "-Infinity", "1e400", "-1e400")):
            with self.subTest(token=token):
                current = make_document()
                current["vulnerabilities"][0]["cve"]["metrics"] = {
                    "cvssMetricV31": [{"cvssData": {"baseScore": 0}}]
                }
                paths = self.make_case(f"nonfinite-{index}", current=current)
                raw = paths["current"].read_text(encoding="utf-8")
                paths["current"].write_text(
                    raw.replace('"baseScore": 0', f'"baseScore": {token}'), encoding="utf-8"
                )
                manifest = load_json(paths["current_manifest"])
                manifest["records"][0]["sha256"] = hashlib.sha256(
                    paths["current"].read_bytes()
                ).hexdigest()
                paths["current_manifest"].write_text(json.dumps(manifest), encoding="utf-8")
                status, error = self.run_main(paths)
                self.assertEqual(status, 2)
                self.assertIn("non-finite JSON number", error)
                self.assertFalse(paths["output"].exists())

    def test_nonfinite_serialization_failure_is_controlled(self) -> None:
        paths = self.make_case("nonfinite-serialization")
        with mock.patch(
            "tara_maintenance.nvd_update.diff_nvd_snapshots",
            return_value={"invalid": float("nan")},
        ):
            status, error = self.run_main(paths)
        self.assertEqual(status, 2)
        self.assertIn("standard JSON", error)
        self.assertFalse(paths["output"].exists())

    def test_preoutput_validation_and_induced_write_failure_return_nonzero(self) -> None:
        paths = self.make_case("invalid-json")
        paths["current"].write_text("{not json", encoding="utf-8")
        manifest = load_json(paths["current_manifest"])
        manifest["records"][0]["sha256"] = hashlib.sha256(paths["current"].read_bytes()).hexdigest()
        paths["current_manifest"].write_text(json.dumps(manifest), encoding="utf-8")
        status, _ = self.run_main(paths)
        self.assertEqual(status, 2)
        self.assertFalse(paths["output"].exists())

        paths = self.make_case("write-failure")
        with mock.patch.object(Path, "write_text", side_effect=OSError("induced write failure")):
            status, error = self.run_main(paths)
        self.assertEqual(status, 2)
        self.assertIn("induced write failure", error)
        self.assertNotIn("success", error.lower())

    def test_real_cli_repeated_output_is_byte_identical_and_raw_files_unchanged(self) -> None:
        paths = self.make_case("deterministic")
        previous_bytes = paths["previous"].read_bytes()
        current_bytes = paths["current"].read_bytes()
        first_status, _ = self.run_main(paths)
        first = paths["output"].read_bytes()
        second_status, _ = self.run_main(paths)
        second = paths["output"].read_bytes()
        self.assertEqual((first_status, second_status), (0, 0))
        self.assertEqual(first, second)
        self.assertEqual(paths["previous"].read_bytes(), previous_bytes)
        self.assertEqual(paths["current"].read_bytes(), current_bytes)


if __name__ == "__main__":
    unittest.main()
