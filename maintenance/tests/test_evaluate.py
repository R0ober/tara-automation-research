from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tara_maintenance import InputError, load_json
from tara_maintenance.baseline import JsonObject
from tara_maintenance.evaluate import evaluate_dataset, main

MAINTENANCE_DIR = Path(__file__).resolve().parents[1]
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


class EvaluationTests(unittest.TestCase):
    tara: JsonObject
    architecture: JsonObject
    def setUp(self) -> None:
        self.tara = {
            "tara_metadata": {"item_id": "ITEM-1"},
            "threat_scenarios_and_attack_trees": [],
        }
        self.architecture = {
            "item_definition": {"item_id": "ITEM-1"},
            "components": [{"component_id": "COMP-1", "name": "Controller"}],
        }

    @staticmethod
    def case(expected: str, change_id: str) -> JsonObject:
        return {
            "expected_decision": expected,
            "expected_components": ["COMP-1"] if expected != "unresolved" else [],
            "change": {
                "change_id": change_id,
                "type": "vulnerability",
                "cve_id": "CVE-2026-0001",
                "affected_components": ["COMP-1"] if expected != "unresolved" else ["UNKNOWN"],
                "source": "evaluation test",
            },
        }

    def test_unresolved_is_separate_from_recall_and_false_positive_rate(self) -> None:
        dataset = {
            "dataset_id": "metrics-test",
            "cases": [
                self.case("review_required", "TP"),
                self.case("no_review", "FP"),
                self.case("unresolved", "UNRESOLVED"),
            ],
        }
        # Existing-CVE suppression makes the expected review case a false negative.
        self.tara["threat_scenarios_and_attack_trees"] = [
            {
                "threat_scenario_id": "TS-1",
                "attack_tree": {
                    "node_id": "LEAF-1",
                    "target_component": "COMP-1",
                    "vulnerability_reference": "CVE-2026-0001",
                },
            }
        ]

        result = evaluate_dataset(self.tara, self.architecture, dataset)
        summary = result["summary"]

        self.assertEqual(summary["false_negative"], 1)
        self.assertEqual(summary["false_positive"], 0)
        self.assertEqual(summary["detection_recall"], 0)
        self.assertEqual(summary["false_positive_rate"], 0)
        self.assertEqual(summary["unresolved"], 1)

    def test_shared_synthetic_dataset_meets_all_rule_labels(self) -> None:
        dataset = load_json(
            MAINTENANCE_DIR / "experiments" / "datasets" / "synthetic-maintenance.json"
        )
        tara = load_json(TARA_PATH)
        architecture = load_json(ARCHITECTURE_PATH)

        result = evaluate_dataset(tara, architecture, dataset)

        self.assertEqual(result["summary"]["total"], 12)
        self.assertEqual(result["summary"]["decision_accuracy"], 1.0)
        self.assertEqual(result["summary"]["detection_recall"], 1.0)
        self.assertEqual(result["summary"]["false_positive_rate"], 0.0)
        self.assertEqual(result["summary"]["evidence_support_rate"], 1.0)
        self.assertEqual(result["summary"]["unresolved"], 2)

    def test_external_changes_reject_duplicate_ids_before_indexing(self) -> None:
        case = self.case("review_required", "DUPLICATE")
        labels = {"cases": [{"change_id": "DUPLICATE", "expected_decision": "review_required"}]}

        with self.assertRaises(InputError):
            evaluate_dataset(
                self.tara,
                self.architecture,
                labels,
                {"changes": [case["change"], case["change"]]},
            )


    def test_evaluate_dataset_forwards_exact_inventory_mode(self) -> None:
        case = self.case("review_required", "MODE")
        prediction = {
            "change_id": "MODE",
            "change_type": "vulnerability",
            "decision": "review_required",
            "evidence": {
                "source": {"name": "evaluation test"},
                "matched_components": [{"component_id": "COMP-1"}],
                "unresolved_identifiers": {"components": [], "cpes": []},
            },
        }
        with patch(
            "tara_maintenance.evaluate.evaluate_changes",
            return_value={"recommendations": [prediction]},
        ) as evaluate_changes:
            evaluate_dataset(
                self.tara,
                self.architecture,
                {"cases": [case]},
                inventory_mode="closed",
            )

        evaluate_changes.assert_called_once_with(
            self.tara,
            self.architecture,
            {"changes": [case["change"]]},
            inventory_mode="closed",
        )

    def test_configuration_evidence_supports_negative_and_unknown_semantics(self) -> None:
        scenarios = (
            (
                "platform-only",
                "no_review",
                "NOT_APPLICABLE",
                {"result": "TRUE", "reason": None},
                [{"config_index": 0, "node_index": 0, "cpe_index": 0}],
                [],
            ),
            (
                "closed absence",
                "no_review",
                "NOT_APPLICABLE",
                {"result": "FALSE", "reason": None},
                [],
                [],
            ),
            (
                "missing operator",
                "unresolved",
                "UNKNOWN",
                {"result": "UNKNOWN", "reason": "missing_configuration_operator"},
                [],
                [
                    {
                        "config_index": 0,
                        "node_index": 0,
                        "cpe_index": 0,
                        "level": "configuration",
                        "reason": "configuration_unknown",
                    }
                ],
            ),
            (
                "disqualified",
                "no_review",
                "NOT_APPLICABLE",
                {"result": "FALSE", "reason": None},
                [],
                [
                    {
                        "config_index": 0,
                        "node_index": 0,
                        "cpe_index": 0,
                        "level": "node",
                        "reason": "negated",
                    }
                ],
            ),
        )
        for name, decision, applicability, configuration, platforms, disqualified in scenarios:
            with self.subTest(name=name):
                prediction = {
                    "change_id": "CONFIGURATION",
                    "change_type": "vulnerability",
                    "decision": decision,
                    "evidence": {
                        "source": {"name": "configuration evaluation test"},
                        "matched_components": [],
                        "unresolved_identifiers": {"components": [], "cpes": []},
                        "applicability": applicability,
                        "applicability_unknown": applicability == "UNKNOWN",
                        "configuration_evaluation": {
                            "configurations": [configuration],
                            "positive_vulnerable_rules": [],
                            "platform_matches": platforms,
                            "disqualified_matches": disqualified,
                        },
                    },
                }
                case = self.case(decision, "CONFIGURATION")
                case["expected_components"] = []
                with patch(
                    "tara_maintenance.evaluate.evaluate_changes",
                    return_value={"recommendations": [prediction]},
                ):
                    result = evaluate_dataset(
                        self.tara, self.architecture, {"cases": [case]}
                    )

                self.assertTrue(result["cases"][0]["evidence_supported"])

    def test_configuration_expected_components_mean_positive_vulnerable_matches(self) -> None:
        identity = {"config_index": 0, "node_index": 0, "cpe_index": 0}
        prediction = {
            "change_id": "CONFIGURATION",
            "change_type": "vulnerability",
            "decision": "review_required",
            "evidence": {
                "source": {"name": "configuration evaluation test"},
                "matched_components": [{"component_id": "COMP-1"}],
                "unresolved_identifiers": {"components": [], "cpes": []},
                "applicability": "APPLICABLE",
                "applicability_unknown": False,
                "configuration_evaluation": {
                    "configurations": [{"result": "TRUE", "reason": None}],
                    "positive_vulnerable_rules": [identity],
                    "platform_matches": [identity],
                    "disqualified_matches": [],
                },
            },
        }
        for expected_components, supported in ((["COMP-1"], True), ([], False)):
            with self.subTest(expected_components=expected_components):
                case = self.case("review_required", "CONFIGURATION")
                case["expected_components"] = expected_components
                with patch(
                    "tara_maintenance.evaluate.evaluate_changes",
                    return_value={"recommendations": [prediction]},
                ):
                    result = evaluate_dataset(
                        self.tara, self.architecture, {"cases": [case]}
                    )

                self.assertEqual(
                    result["cases"][0]["evidence_supported"], supported
                )

    def test_evaluate_cli_forwards_inventory_mode_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            for name in ("tara.json", "architecture.json", "dataset.json"):
                (directory / name).write_text("{}", encoding="utf-8")
            config = directory / "maintenance.json"
            config.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "tara_path": str(directory / "tara.json"),
                        "architecture_path": str(directory / "architecture.json"),
                        "inventory_mode": "closed",
                    }
                ),
                encoding="utf-8",
            )
            for cli_mode, expected in ((None, "closed"), ("open", "open")):
                with self.subTest(cli_mode=cli_mode):
                    arguments = [
                        "--config",
                        str(config),
                        "--dataset",
                        str(directory / "dataset.json"),
                    ]
                    if cli_mode is not None:
                        arguments.extend(("--inventory-mode", cli_mode))
                    with patch(
                        "tara_maintenance.evaluate.evaluate_dataset",
                        return_value={"summary": {}, "cases": []},
                    ) as evaluate, redirect_stdout(io.StringIO()):
                        status = main(arguments)

                    self.assertEqual(status, 0)
                    self.assertEqual(
                        evaluate.call_args.kwargs["inventory_mode"], expected
                    )

    def test_missing_or_null_tara_path_returns_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            config = directory / "maintenance.json"
            for with_null in (True, False):
                with self.subTest(with_null=with_null):
                    document = {
                        "schema_version": "1.0",
                        "architecture_path": "architecture.json",
                    }
                    if with_null:
                        document["tara_path"] = None
                    config.write_text(json.dumps(document), encoding="utf-8")
                    stderr = io.StringIO()

                    with redirect_stderr(stderr):
                        status = main(
                            [
                                "--config",
                                str(config),
                                "--dataset",
                                str(directory / "dataset.json"),
                            ]
                        )

                    self.assertEqual(status, 2)
                    self.assertIn("requires non-null: tara_path", stderr.getvalue())
                    self.assertNotIn("TypeError", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
