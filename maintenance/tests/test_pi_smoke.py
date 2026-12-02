from __future__ import annotations

import copy
import unittest

from experiments.pi_smoke import (
    EXPECTED_ARGUMENTS,
    EXPECTED_SUMMARY,
    SCENARIOS,
    validate_example_run,
    validate_run,
)
from tara_maintenance.baseline import JsonObject


class PiSmokeValidationTests(unittest.TestCase):
    report: JsonObject
    events: list[JsonObject]

    def setUp(self) -> None:
        self.report: JsonObject = {
            "summary": dict(EXPECTED_SUMMARY),
            "recommendations": [
                {
                    "change_id": "VULN-1",
                    "vulnerability_id": "CVE-2026-0001",
                    "decision": "review_required",
                }
            ],
        }
        self.events = [
            {
                "type": "tool_execution_start",
                "toolName": "tara_maintenance",
                "args": dict(EXPECTED_ARGUMENTS),
            },
            {
                "type": "tool_execution_end",
                "toolName": "tara_maintenance",
                "result": {"content": []},
            },
            {
                "type": "message_end",
                "message": {
                    "role": "assistant",
                    "stopReason": "stop",
                    "content": [
                        {
                            "type": "text",
                            "text": "VULN-1 CVE-2026-0001 review_required",
                        }
                    ],
                },
            },
        ]
        self.nvd_scenario = SCENARIOS["nvd"]
        self.nvd_events = copy.deepcopy(self.events)
        self.nvd_events[0]["args"] = dict(self.nvd_scenario.arguments)
        self.nvd_report: JsonObject = {
            "summary": dict(self.nvd_scenario.expected_summary),
            "recommendations": [
                {
                    "change_id": "VULN-1",
                    "vulnerability_id": "CVE-2026-0001",
                    "decision": "review_required",
                    "evidence": {
                        "configuration_evaluation": {
                            "configurations": [],
                            "positive_vulnerable_rules": [],
                            "platform_matches": [],
                            "disqualified_matches": [],
                        },
                        "source": {
                            "snapshot_id": "dataset/CVE-2026-0001.json",
                            "snapshot_sha256": "a" * 64,
                            "api_timestamp": "2026-11-22T09:54:08.673",
                            "api_url": "https://example.test/CVE-2026-0001.json",
                        },
                    },
                }
            ],
        }

    def test_valid_tool_run_and_response_pass(self) -> None:
        self.assertEqual(validate_example_run(self.events, self.report), [])

    def test_valid_nvd_evidence_passes_nvd_only_gates(self) -> None:
        failures = validate_run(self.nvd_events, self.nvd_report, self.nvd_scenario)

        self.assertEqual(failures, [])

    def test_each_missing_configuration_evaluation_array_fails(self) -> None:
        evaluation = self.nvd_report["recommendations"][0]["evidence"][
            "configuration_evaluation"
        ]
        for field in evaluation:
            with self.subTest(field=field):
                report = copy.deepcopy(self.nvd_report)
                del report["recommendations"][0]["evidence"][
                    "configuration_evaluation"
                ][field]

                failures = validate_run(self.nvd_events, report, self.nvd_scenario)

                self.assertIn(
                    f"Recommendation 0 configuration_evaluation.{field} must be an array",
                    failures,
                )

    def test_each_missing_snapshot_provenance_field_fails(self) -> None:
        source = self.nvd_report["recommendations"][0]["evidence"]["source"]
        for field in source:
            with self.subTest(field=field):
                report = copy.deepcopy(self.nvd_report)
                del report["recommendations"][0]["evidence"]["source"][field]

                failures = validate_run(self.nvd_events, report, self.nvd_scenario)

                self.assertIn(
                    "Recommendation 0 requires complete NVD snapshot provenance",
                    failures,
                )

    def test_malformed_recommendations_return_validation_failures(self) -> None:
        cases = [
            {"decision": "review_required"},
            {"change_id": "VULN-1"},
            None,
        ]
        for recommendation in cases:
            with self.subTest(recommendation=recommendation):
                self.report["recommendations"] = [recommendation]

                failures = validate_example_run(self.events, self.report)

                self.assertTrue(
                    any("Recommendation 0" in failure for failure in failures),
                    failures,
                )

    def test_non_list_recommendations_return_validation_failure(self) -> None:
        self.report["recommendations"] = {"change_id": "VULN-1"}

        failures = validate_example_run(self.events, self.report)

        self.assertIn("Report recommendations must be an array", failures)

    def test_non_object_evidence_returns_validation_failure(self) -> None:
        self.report["recommendations"][0]["evidence"] = []

        failures = validate_example_run(self.events, self.report)

        self.assertIn("Recommendation 0 evidence must be an object", failures)

    def test_non_string_subject_returns_validation_failure(self) -> None:
        self.report["recommendations"][0]["vulnerability_id"] = 123

        failures = validate_example_run(self.events, self.report)

        self.assertTrue(any("non-string subject" in failure for failure in failures))

    def test_malformed_evidence_details_return_validation_failures(self) -> None:
        cases = [
            ({"matched_software": ["cpe:2.3:a:example:product:1.0"]}, "entries"),
            ({"matched_software": [None]}, "entries"),
            ({"unresolved_identifiers": []}, "unresolved_identifiers"),
        ]
        for evidence, expected in cases:
            with self.subTest(evidence=evidence):
                self.report["recommendations"][0]["evidence"] = evidence

                failures = validate_example_run(self.events, self.report)

                self.assertTrue(any(expected in failure for failure in failures), failures)

    def test_wrong_example_path_fails(self) -> None:
        self.events[0]["args"] = {
            **EXPECTED_ARGUMENTS,
            "changes_path": "data/changes.json",
        }

        failures = validate_example_run(self.events, self.report)

        self.assertTrue(any("Incorrect tool arguments" in failure for failure in failures))

    def test_missing_tool_call_fails(self) -> None:
        failures = validate_example_run(self.events[2:], self.report)

        self.assertIn("Expected exactly one complete tool call", failures[0])

    def test_editorial_identifier_correction_fails(self) -> None:
        self.events[2]["message"]["content"][0]["text"] = (
            "VULN-1 CVE-2026-0002? No — CVE-2026-0001 review_required"
        )

        failures = validate_example_run(self.events, self.report)

        self.assertTrue(any("questioned CVE" in failure for failure in failures))

    def test_unsupported_truncation_claim_fails(self) -> None:
        self.events[1]["result"]["details"] = {"truncated": False}
        self.events[2]["message"]["content"][0]["text"] += "; output was truncated"

        failures = validate_example_run(self.events, self.report)

        self.assertTrue(any("truncation claim" in failure for failure in failures))

    def test_incomplete_cpe_evidence_fails(self) -> None:
        self.report["recommendations"][0]["evidence"] = {
            "matched_software": [
                {"cpe": "cpe:2.3:a:example:product:1.0:*:*:*:*:*:*:*"}
            ]
        }
        self.events[2]["message"]["content"][0]["text"] += (
            "; matched cpe:2.3:a:example:product:1.0"
        )

        failures = validate_example_run(self.events, self.report)

        self.assertTrue(any("unsupported CPE" in failure for failure in failures))

    def test_component_match_cannot_be_described_as_cpe_match(self) -> None:
        self.report["recommendations"][0]["evidence"] = {
            "matched_components": [
                {"component_id": "COMP-1", "matched_by": ["affected_components"]}
            ],
            "matched_software": [],
        }
        self.events[2]["message"]["content"][0]["text"] += "; matched by exact CPE"

        failures = validate_example_run(self.events, self.report)

        self.assertTrue(any("false CPE matching claim" in failure for failure in failures))

    def test_wildcard_cpe_from_range_evidence_is_accepted(self) -> None:
        wildcard = "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"
        self.report["recommendations"][0]["evidence"] = {
            "matched_cpe_rules": [{"cpe": wildcard}],
            "matched_software": [],
        }
        self.events[2]["message"]["content"][0]["text"] += f"; rule {wildcard}"

        self.assertEqual(validate_example_run(self.events, self.report), [])

    def test_unresolved_cpe_with_sentence_punctuation_is_accepted(self) -> None:
        wildcard = "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"
        self.report["recommendations"][0]["evidence"] = {
            "matched_software": [],
            "unresolved_identifiers": {"cpes": [wildcard]},
        }
        self.events[2]["message"]["content"][0]["text"] += f"; unresolved {wildcard},"

        self.assertEqual(validate_example_run(self.events, self.report), [])


if __name__ == "__main__":
    unittest.main()
