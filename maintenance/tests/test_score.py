from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from experiments.evaluation.score import main, metrics, wilson_interval


class ScoreTests(unittest.TestCase):
    def score(
        self,
        references: list[tuple[str, str]],
        recommendations: list[dict],
        regression_ids: set[str] | None = None,
    ) -> dict:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            reference_path = root / "reference.json"
            report_path = root / "report.json"
            mapping_path = root / "mapping.json"
            output_directory = root / "results"
            reference_path.write_text(
                json.dumps(
                    {
                        "labels": [
                            {"case_id": case_id, "decision": decision}
                            for case_id, decision in references
                        ]
                    }
                ),
                encoding="utf-8",
            )
            report_path.write_text(
                json.dumps({"recommendations": recommendations}), encoding="utf-8"
            )
            mapping_path.write_text(
                json.dumps(
                    {
                        "mapping": [
                            {
                                "case_id": case_id,
                                "change_id": case_id,
                                "stratum": "test",
                            }
                            for case_id, _ in references
                        ]
                    }
                ),
                encoding="utf-8",
            )
            arguments = [
                "--reference",
                str(reference_path),
                "--report",
                str(report_path),
                "--mapping",
                str(mapping_path),
                "--output-directory",
                str(output_directory),
            ]
            if regression_ids is not None:
                regression_path = root / "regression.json"
                regression_path.write_text(
                    json.dumps(
                        {"changes": [{"change_id": change_id} for change_id in regression_ids]}
                    ),
                    encoding="utf-8",
                )
                arguments.extend(("--regression-changes", str(regression_path)))
            with redirect_stdout(io.StringIO()):
                exit_code = main(arguments)
            self.assertEqual(exit_code, 0)
            return json.loads((output_directory / "metrics.json").read_text())

    def assert_invalid_report(self, recommendations: list[dict], message: str) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "reference.json").write_text(
                json.dumps({"labels": [{"case_id": "CASE-1", "decision": "no_review"}]}),
                encoding="utf-8",
            )
            (root / "report.json").write_text(
                json.dumps({"recommendations": recommendations}), encoding="utf-8"
            )
            (root / "mapping.json").write_text(
                json.dumps(
                    {
                        "mapping": [
                            {
                                "case_id": "CASE-1",
                                "change_id": "CASE-1",
                                "stratum": "test",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
                main(
                    [
                        "--reference",
                        str(root / "reference.json"),
                        "--report",
                        str(root / "report.json"),
                        "--mapping",
                        str(root / "mapping.json"),
                        "--output-directory",
                        str(root / "results"),
                    ]
                )
            self.assertEqual(raised.exception.code, 2)
            self.assertIn(message, stderr.getvalue())
            self.assertFalse((root / "results" / "metrics.json").exists())

    def test_incomplete_report_is_rejected_instead_of_inflating_recall(self) -> None:
        self.assert_invalid_report([], "Missing predictions for cases: CASE-1")

    def test_duplicate_prediction_is_rejected(self) -> None:
        prediction = {"change_id": "CASE-1", "decision": "no_review"}
        self.assert_invalid_report([prediction, prediction], "Duplicate prediction")

    def test_unknown_decision_is_rejected(self) -> None:
        self.assert_invalid_report(
            [{"change_id": "CASE-1", "decision": "safe"}], "Unknown decision"
        )

    def test_extra_prediction_is_reported_without_changing_scored_cases(self) -> None:
        result = self.score(
            [("CASE-1", "no_review")],
            [
                {"change_id": "CASE-1", "decision": "no_review"},
                {"change_id": "UNMAPPED", "decision": "review_required"},
            ],
        )

        self.assertEqual(result["cases"], 1)
        self.assertEqual(result["extra_predictions"], ["UNMAPPED"])

    def test_evidence_rate_uses_all_predicted_review_cases(self) -> None:
        result = self.score(
            [("POSITIVE", "review_required"), ("FALSE-1", "no_review"), ("FALSE-2", "no_review")],
            [
                {
                    "change_id": "POSITIVE",
                    "decision": "review_required",
                    "evidence": {
                        "source": {"name": "fixture"},
                        "matched_components": [{"component_id": "COMP-1"}],
                    },
                },
                {"change_id": "FALSE-1", "decision": "review_required"},
                {"change_id": "FALSE-2", "decision": "review_required"},
            ],
        )

        self.assertEqual(result["predicted_review_required"], 3)
        self.assertEqual(result["evidence_supported"], 1)
        self.assertEqual(result["evidence_support_rate"], 1 / 3)

    def test_negative_abstention_is_not_a_true_negative(self) -> None:
        result = metrics(
            [
                ("FALSE", "no_review", "review_required"),
                ("ABSTAINED", "no_review", "undecidable"),
                ("NEGATIVE", "no_review", "no_review"),
            ],
            strict=True,
        )

        self.assertEqual(result["fp"], 1)
        self.assertEqual(result["tn"], 1)
        self.assertEqual(result["abstained_negative"], 1)
        self.assertEqual(result["fpr"], 0.5)


    def test_regression_and_new_samples_are_scored_separately(self) -> None:
        result = self.score(
            [("REGRESSION", "review_required"), ("NEW", "no_review")],
            [
                {"change_id": "REGRESSION", "decision": "no_review"},
                {"change_id": "NEW", "decision": "review_required"},
            ],
            regression_ids={"REGRESSION"},
        )

        groups = result["by_sample_group"]
        self.assertEqual(groups["regression"]["strict"]["recall"], 0.0)
        self.assertIsNone(groups["regression"]["overall"]["fpr"])
        self.assertEqual(groups["new"]["overall"]["fpr"], 1.0)
        self.assertEqual(groups["new"]["overall"]["cases"], 1)


    def test_wilson_interval_does_not_collapse_for_perfect_recall(self) -> None:
        lower, upper = wilson_interval(17, 17)

        self.assertAlmostEqual(lower, 0.8156818649911483, places=12)
        self.assertEqual(upper, 1.0)


if __name__ == "__main__":
    unittest.main()
