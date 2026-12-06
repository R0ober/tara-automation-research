from __future__ import annotations

import copy
import unittest
from unittest.mock import patch

from tara_maintenance import InputError, evaluate_changes
from tara_maintenance.evaluate import evaluate_dataset
from tara_maintenance.review import build_reviewed_tara

WIDGET = "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"
ABSENT = "cpe:2.3:a:acme:absent:1.0:*:*:*:*:*:*:*"
EXCLUDED = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
MATCH_ID = "11111111-1111-1111-1111-111111111111"
CVE_ID = "CVE-2026-2001"
PREVIOUS_SNAPSHOT = {
    "snapshot_id": "history/CVE-2026-2001.json",
    "sha256": "a" * 64,
    "api_timestamp": "2026-01-02T00:00:00.000",
    "api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-2001",
}
CURRENT_SNAPSHOT = {
    "snapshot_id": "current/CVE-2026-2001.json",
    "sha256": "b" * 64,
    "api_timestamp": "2026-02-02T00:00:00.000",
    "api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-2001",
}
POLICIES = {
    "last_modified": "record_only",
    "vulnerability_status": "analyst_review",
    "cvss": "analyst_review",
    "cisa": "analyst_review",
    "descriptions": "analyst_review",
    "configurations": "analyst_review",
}


def configuration(criteria: str = WIDGET) -> dict:
    ranges = {"version_end_including": "0.9"} if criteria == EXCLUDED else {}
    return {
        "config_index": 0,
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
                        "criteria": criteria,
                        "match_criteria_id": MATCH_ID,
                        **ranges,
                    }
                ],
            }
        ],
    }


def architecture() -> dict:
    return {
        "item_definition": {"item_id": "ITEM-UPDATE"},
        "components": [
            {
                "component_id": "COMP-APP",
                "name": "Application",
                "hosted_software": [
                    {"name": "Widget", "version": "1.0", "cpe": WIDGET}
                ],
            }
        ],
    }


def tara(reference: str = "on-target") -> dict:
    vulnerability_reference = None
    target_component = "COMP-APP"
    if reference != "none":
        vulnerability_reference = CVE_ID
        if reference == "off-target":
            target_component = "COMP-OTHER"
    return {
        "tara_metadata": {
            "document_id": "TARA-UPDATE",
            "version": "1",
            "item_id": "ITEM-UPDATE",
        },
        "threat_scenarios_and_attack_trees": [
            {
                "threat_scenario_id": "TS-UPDATE",
                "attack_tree": {
                    "node_id": "LEAF-UPDATE",
                    "title": "Synthetic vulnerability reference",
                    "target_component": target_component,
                    "vulnerability_reference": vulnerability_reference,
                },
            }
        ],
    }


def difference(
    field: str, before: object, after: object, operation: str = "modified"
) -> dict:
    return {
        "field": field,
        "operation": operation,
        "before": copy.deepcopy(before),
        "after": copy.deepcopy(after),
        "policy": POLICIES[field],
    }


def make_change(
    differences: list[dict] | None = None,
    *,
    criteria: str = WIDGET,
    change_class: str | None = None,
    raw_snapshots_differ: bool | None = None,
) -> dict:
    differences = copy.deepcopy(differences or [])
    fields = [item["field"] for item in differences]
    if change_class is None:
        change_class = (
            "no_monitored_change"
            if not fields
            else "metadata_only"
            if fields == ["last_modified"]
            else "content_updated"
        )
    if raw_snapshots_differ is None:
        raw_snapshots_differ = bool(differences)
    previous = copy.deepcopy(PREVIOUS_SNAPSHOT)
    current = copy.deepcopy(CURRENT_SNAPSHOT)
    if not raw_snapshots_differ:
        current["sha256"] = previous["sha256"]
    configurations = [configuration(criteria)]
    change = {
        "change_id": "UPDATE-1",
        "type": "vulnerability",
        "cve_id": CVE_ID,
        "configurations": configurations,
        "source": "NVD",
        "source_url": current["api_url"],
        "summary": "Synthetic NVD update",
        "published": "2026-01-01T00:00:00.000",
        "last_modified": "2026-02-01T00:00:00.000",
        "vulnerability_status": "Analyzed",
        "source_snapshot": copy.deepcopy(current),
        "cve_update": {
            "schema_version": "1.0",
            "change_class": change_class,
            "raw_snapshots_differ": raw_snapshots_differ,
            "changed_fields": fields,
            "changes": differences,
            "previous_source_snapshot": previous,
            "current_source_snapshot": current,
        },
    }
    for item in differences:
        field = item["field"]
        if field == "last_modified":
            change["last_modified"] = item["after"]
        elif field == "vulnerability_status":
            change["vulnerability_status"] = item["after"]
        elif field == "cisa":
            if item["after"] is None:
                change.pop("cisa", None)
            else:
                change["cisa"] = copy.deepcopy(item["after"])
        elif field == "configurations":
            change["configurations"] = copy.deepcopy(item["after"])
    return change


def metadata_difference() -> dict:
    return difference(
        "last_modified",
        "2026-01-01T00:00:00.000",
        "2026-02-01T00:00:00.000",
    )


def status_difference(before: str = "Awaiting Analysis", after: str = "Analyzed") -> dict:
    return difference("vulnerability_status", before, after)


def content_differences() -> dict[str, dict]:
    old_cvss = {"v40": [], "v31": [], "v30": [], "v2": [{"source": "old"}]}
    new_cvss = {"v40": [], "v31": [], "v30": [], "v2": [{"source": "new"}]}
    old_cisa = {
        "exploit_added": "2026-01-01",
        "action_due": "2026-02-01",
        "required_action": "Apply updates.",
        "vulnerability_name": "Old name",
    }
    new_cisa = {**old_cisa, "vulnerability_name": "New name"}
    return {
        "vulnerability_status": status_difference(),
        "cvss": difference("cvss", old_cvss, new_cvss),
        "cisa": difference("cisa", old_cisa, new_cisa),
        "descriptions": difference(
            "descriptions",
            [{"lang": "en", "value": "Old description"}],
            [{"lang": "en", "value": "New description"}],
        ),
        "configurations": difference(
            "configurations", [configuration(ABSENT)], [configuration()]
        ),
    }


class NvdUpdateBaselineTests(unittest.TestCase):
    def evaluate_one(self, change: dict, reference: str = "on-target") -> dict:
        report = evaluate_changes(
            tara(reference), architecture(), {"changes": [change]}
        )
        self.assertEqual(report["summary"]["total"], 1)
        return report["recommendations"][0]

    def test_on_target_content_changes_require_review_and_others_do_not(self) -> None:
        for field, item in content_differences().items():
            with self.subTest(field=field):
                before = "Rejected" if field == "vulnerability_status" else "Awaiting Analysis"
                if field == "vulnerability_status":
                    item = status_difference(before=before)
                result = self.evaluate_one(make_change([item]))
                self.assertEqual(result["decision"], "review_required")
                self.assertIn(field.split("_")[0], result["rationale"].lower())
                self.assertEqual(
                    result["evidence"]["cve_update"], make_change([item])["cve_update"]
                )
        differences = content_differences()
        result = self.evaluate_one(
            make_change([differences["cvss"], differences["cisa"]])
        )
        self.assertEqual(result["decision"], "review_required")
        self.assertIn("CVSS, CISA", result["rationale"])
        for differences in ([], [metadata_difference()]):
            with self.subTest(class_name="no-change" if not differences else "metadata"):
                result = self.evaluate_one(make_change(differences))
                self.assertEqual(result["decision"], "no_review")
                self.assertIn("on-target", result["rationale"])
                self.assertIn("no content-triggered review", result["rationale"])
                self.assertIn("cve_update", result["evidence"])

    def test_rejection_transition_reference_and_unknown_precedence(self) -> None:
        rejected = status_difference(after="Rejected")
        for reference, criteria, expected in (
            ("on-target", WIDGET, "review_required"),
            ("off-target", WIDGET, "review_required"),
            ("on-target", EXCLUDED, "review_required"),
            ("off-target", EXCLUDED, "review_required"),
            ("on-target", "not-a-cpe", "review_required"),
            ("off-target", "not-a-cpe", "review_required"),
            ("none", WIDGET, "review_required"),
            ("none", EXCLUDED, "no_review"),
            ("none", "not-a-cpe", "unresolved"),
        ):
            with self.subTest(reference=reference, criteria=criteria):
                result = self.evaluate_one(
                    make_change([rejected], criteria=criteria), reference
                )
                self.assertEqual(result["decision"], expected)
                self.assertIn("cve_update", result["evidence"])

    def test_unknown_precedes_content_and_metadata_updates(self) -> None:
        for differences in (
            [],
            [metadata_difference()],
            [status_difference()],
            [content_differences()["cvss"]],
        ):
            with self.subTest(fields=[item["field"] for item in differences]):
                result = self.evaluate_one(
                    make_change(differences, criteria="not-a-cpe")
                )
                self.assertEqual(result["decision"], "unresolved")
                self.assertIn("UNKNOWN", result["rationale"])
                self.assertEqual(
                    result["evidence"]["cve_update"]["changed_fields"],
                    [item["field"] for item in differences],
                )

    def test_negative_applicability_conflict_is_never_suppressed(self) -> None:
        for reference in ("on-target", "off-target"):
            for differences in (
                [],
                [metadata_difference()],
                [status_difference()],
            ):
                with self.subTest(reference=reference, differences=differences):
                    result = self.evaluate_one(
                        make_change(differences, criteria=EXCLUDED), reference
                    )
                    self.assertEqual(result["decision"], "review_required")
                    self.assertIn("conflict", result["rationale"])
        result = self.evaluate_one(
            make_change([status_difference()], criteria=EXCLUDED), "none"
        )
        self.assertEqual(result["decision"], "no_review")
        self.assertIn("NOT_APPLICABLE", result["rationale"])
        self.assertIn("no TARA reference", result["rationale"])

    def test_applicable_without_on_target_reference_always_requires_review(self) -> None:
        for reference in ("none", "off-target"):
            for differences in (
                [],
                [metadata_difference()],
                [status_difference()],
            ):
                with self.subTest(reference=reference, differences=differences):
                    result = self.evaluate_one(make_change(differences), reference)
                    self.assertEqual(result["decision"], "review_required")
                    self.assertIn(
                        "off-target" if reference == "off-target" else "new CVE",
                        result["rationale"],
                    )

    def test_update_evidence_is_complete_deep_copy_and_current_source_is_retained(self) -> None:
        change = make_change([metadata_difference(), status_difference()])
        result = self.evaluate_one(change)
        self.assertIsNot(result["evidence"]["cve_update"], change["cve_update"])
        self.assertEqual(result["evidence"]["cve_update"], change["cve_update"])
        self.assertEqual(
            result["evidence"]["source"]["snapshot_id"], CURRENT_SNAPSHOT["snapshot_id"]
        )
        self.assertEqual(
            result["evidence"]["source"]["snapshot_sha256"], CURRENT_SNAPSHOT["sha256"]
        )
        result["evidence"]["cve_update"]["changed_fields"].append("cvss")
        self.assertEqual(
            change["cve_update"]["changed_fields"],
            ["last_modified", "vulnerability_status"],
        )

    def test_review_overlay_preserves_update_evidence_and_round_trip(self) -> None:
        change = make_change([content_differences()["cvss"]])
        original_tara = tara()
        report = evaluate_changes(original_tara, architecture(), {"changes": [change]})

        reviewed = build_reviewed_tara(original_tara, report)
        overlay = reviewed["maintenance_review"]
        self.assertEqual(
            overlay["recommendations"][0]["evidence"]["cve_update"],
            change["cve_update"],
        )
        restored = copy.deepcopy(reviewed)
        restored.pop("maintenance_review")
        self.assertEqual(restored, original_tara)

    def test_update_validation_error_includes_change_context_and_cause(self) -> None:
        for include_change_id in (True, False):
            change = make_change()
            change["cve_update"]["schema_version"] = "2.0"
            if not include_change_id:
                change.pop("change_id")

            with self.subTest(include_change_id=include_change_id):
                with self.assertRaises(InputError) as caught:
                    evaluate_changes(tara(), architecture(), {"changes": [change]})
                message = str(caught.exception)
                self.assertIn("index 0", message)
                if include_change_id:
                    self.assertIn("UPDATE-1", message)
                self.assertIsInstance(caught.exception.__cause__, InputError)

    def test_wrong_update_context_is_rejected_before_dispatch(self) -> None:
        valid = make_change()
        wrong_source = copy.deepcopy(valid)
        wrong_source["source"] = "Other"
        legacy = copy.deepcopy(valid)
        legacy.pop("configurations")
        legacy["affected_components"] = ["COMP-APP"]
        component = {
            "change_id": "UPDATE-1",
            "type": "component_change",
            "component_id": "COMP-APP",
            "source": "NVD",
            "before": {},
            "after": {"version": "2"},
            "cve_update": copy.deepcopy(valid["cve_update"]),
        }
        for change in (wrong_source, legacy, component):
            with self.subTest(type=change["type"], source=change["source"]):
                with self.assertRaises(InputError):
                    evaluate_changes(tara(), architecture(), {"changes": [change]})

    def test_configuration_change_without_update_retains_existing_behavior(self) -> None:
        change = make_change()
        change.pop("cve_update")
        result = self.evaluate_one(change)
        self.assertEqual(result["decision"], "no_review")
        self.assertNotIn("cve_update", result["evidence"])
        self.assertEqual(
            result["rationale"],
            "CVE-2026-2001 is already referenced by the existing TARA for a positively matched component.",
        )


class NvdUpdateEvaluationTests(unittest.TestCase):
    def evaluate(self, change: dict, expected: str = "review_required") -> dict:
        expected_components = ["COMP-APP"] if change["configurations"][0]["nodes"][0]["cpe_match"][0]["criteria"] == WIDGET else []
        return evaluate_dataset(
            tara(),
            architecture(),
            {
                "dataset_id": "NVD-UPDATE-EVALUATION",
                "synthetic": True,
                "cases": [
                    {
                        "change_id": change["change_id"],
                        "expected_decision": expected,
                        "expected_components": expected_components,
                        "change": change,
                    }
                ],
            },
        )

    def test_valid_update_evidence_is_supported(self) -> None:
        for differences, expected in (
            ([status_difference()], "review_required"),
            ([metadata_difference()], "no_review"),
            ([], "no_review"),
        ):
            with self.subTest(expected=expected):
                result = self.evaluate(make_change(differences), expected)
                self.assertTrue(result["cases"][0]["correct"])
                self.assertTrue(result["cases"][0]["evidence_supported"])
                self.assertEqual(result["summary"]["evidence_support_rate"], 1.0)

    def test_kev_added_trigger_is_supported_as_update_rationale(self) -> None:
        from pathlib import Path
        import tempfile

        from tara_maintenance.enrichment import Enrichment, load_kev_snapshot

        directory = Path(tempfile.mkdtemp())
        header = (
            "cveID,dateAdded,dueDate,knownRansomwareCampaignUse\n"
        )
        previous_path = directory / "previous.csv"
        current_path = directory / "current.csv"
        previous_path.write_text(header, encoding="utf-8")
        current_path.write_text(
            header + f"{CVE_ID},2026-11-15,2026-12-01,Unknown\n",
            encoding="utf-8",
        )
        enrichment = Enrichment(
            kev_previous=load_kev_snapshot(
                previous_path, retrieved_at="2026-11-01"
            ),
            kev_current=load_kev_snapshot(current_path, retrieved_at="2026-12-01"),
        )
        change = make_change([content_differences()["cvss"]])
        dataset = {
            "cases": [
                {
                    "change_id": "UPDATE-1",
                    "expected_decision": "review_required",
                    "expected_components": ["COMP-APP"],
                }
            ]
        }
        result = evaluate_dataset(
            tara(),
            architecture(),
            dataset,
            {"changes": [change]},
            enrichment=enrichment,
        )
        self.assertEqual(result["cases"][0]["actual_decision"], "review_required")
        self.assertTrue(result["cases"][0]["evidence_supported"])

    def test_closed_matrix_and_after_current_violations_are_rejected(self) -> None:
        two_differences = [status_difference(), content_differences()["cvss"]]
        mutations: list[tuple[str, dict, object]] = []

        def add(name: str, path: tuple[object, ...], value: object) -> None:
            mutations.append((name, {"path": path}, value))

        add("schema", ("cve_update", "schema_version"), "2.0")
        add("duplicate-fields", ("cve_update", "changed_fields"), ["vulnerability_status", "vulnerability_status"])
        add("missing-field", ("cve_update", "changed_fields"), ["vulnerability_status"])
        add("extra-field", ("cve_update", "changed_fields"), ["vulnerability_status", "cvss", "cisa"])
        add("reordered-fields", ("cve_update", "changed_fields"), ["cvss", "vulnerability_status"])
        add("reordered-changes", ("cve_update", "changes"), list(reversed(two_differences)))
        add("wrong-operation", ("cve_update", "changes", 0, "operation"), "added")
        add("wrong-policy", ("cve_update", "changes", 0, "policy"), "record_only")
        add("wrong-class", ("cve_update", "change_class"), "metadata_only")
        add("wrong-hash-relation", ("cve_update", "raw_snapshots_differ"), False)
        add("malformed-hash", ("cve_update", "current_source_snapshot", "sha256"), "xyz")
        add("snapshot-keys", ("cve_update", "current_source_snapshot"), {"snapshot_id": "current"})
        add("provenance", ("source_snapshot", "snapshot_id"), "different.json")
        add("status-after", ("vulnerability_status",), "Rejected")
        add("current-provenance", ("cve_update", "current_source_snapshot", "snapshot_id"), "different.json")

        for name, mutation, value in mutations:
            with self.subTest(name=name):
                change = make_change(copy.deepcopy(two_differences))
                target = change
                path = mutation["path"]
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = copy.deepcopy(value)
                with self.assertRaises(InputError):
                    self.evaluate(change)

        cvss = content_differences()["cvss"]
        empty = {"v40": [], "v31": [], "v30": [], "v2": []}
        for before, after in ((empty, cvss["after"]), (cvss["before"], empty)):
            with self.subTest(empty_cvss="before" if before == empty else "after"):
                item = difference("cvss", before, after)
                with self.assertRaises(InputError):
                    self.evaluate(make_change([item]))

        for field in ("last_modified", "descriptions", "configurations"):
            with self.subTest(illegal_added=field):
                item = metadata_difference() if field == "last_modified" else content_differences()[field]
                item["operation"] = "added"
                item["before"] = None
                with self.assertRaises(InputError):
                    self.evaluate(make_change([item]))

        equivalent = status_difference()
        equivalent["after"] = equivalent["before"]
        with self.assertRaises(InputError):
            self.evaluate(make_change([equivalent]))

    def test_every_after_current_cisa_rule_is_enforced(self) -> None:
        cisa = content_differences()["cisa"]
        for name, mutate in (
            ("last-modified", lambda change: change.update(last_modified="wrong")),
            ("status", lambda change: change.update(vulnerability_status="Rejected")),
            ("cisa-value", lambda change: change["cisa"].update(action_due="wrong")),
            ("cisa-missing", lambda change: change.pop("cisa")),
            ("configurations", lambda change: change.update(configurations=[configuration(ABSENT)])),
        ):
            with self.subTest(name=name):
                item = metadata_difference() if name == "last-modified" else status_difference() if name == "status" else cisa if name.startswith("cisa") else content_differences()["configurations"]
                change = make_change([item])
                mutate(change)
                with self.assertRaises(InputError):
                    self.evaluate(change)

        removed = difference("cisa", cisa["before"], None, "removed")
        change = make_change([removed])
        change["cisa"] = copy.deepcopy(cisa["before"])
        with self.assertRaises(InputError):
            self.evaluate(change)

    def test_decision_and_rationale_inconsistencies_fail_structural_evidence(self) -> None:
        change = make_change([status_difference()])
        report = evaluate_changes(tara(), architecture(), {"changes": [change]})
        for field, value in (
            ("decision", "no_review"),
            ("rationale", "The update is metadata only."),
        ):
            with self.subTest(field=field):
                prediction = copy.deepcopy(report["recommendations"][0])
                prediction[field] = value
                with patch(
                    "tara_maintenance.evaluate.evaluate_changes",
                    return_value={"recommendations": [prediction]},
                ):
                    result = self.evaluate(change)
                self.assertFalse(result["cases"][0]["evidence_supported"])


if __name__ == "__main__":
    unittest.main()
