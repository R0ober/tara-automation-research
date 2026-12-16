from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from experiments.evaluation.run_evaluation import main


class EvaluationRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.dataset = self.root / "dataset"
        self.dataset.mkdir()
        self.cases = [f"CASE-{index:03d}" for index in range(1, 13)]
        self.change_ids = [f"CHANGE-{index:03d}" for index in range(1, 13)]
        self.write_json(
            self.dataset / "changes.json",
            {"changes": [{"change_id": value} for value in self.change_ids]},
        )
        self.write_json(self.dataset / "tara.json", {"tara": "fixture"})
        self.write_json(self.dataset / "architecture.json", {"architecture": "fixture"})
        self.write_json(
            self.dataset / "raw.json", {"record": "original"}
        )
        self.write_json(
            self.dataset / "derived.json", {"record": "derived"}
        )
        self.write_json(
            self.dataset / "annotation-mapping.json",
            {
                "mapping": [
                    {
                        "case_id": case_id,
                        "change_id": change_id,
                        "stratum": "test",
                    }
                    for case_id, change_id in zip(self.cases, self.change_ids)
                ]
            },
        )
        self.write_json(
            self.dataset / "reference.json",
            {
                "reference": [
                    {
                        "case_id": case_id,
                        "decision": "review_required",
                        "adjudicated": index == 2,
                        "note": "Adjudicated fixture" if index == 2 else "",
                    }
                    for index, case_id in enumerate(self.cases)
                ]
            },
        )
        self.write_labels(
            "labels-model-a.json", ["review_required"] * len(self.cases), complete=True
        )
        decisions = ["review_required"] * len(self.cases)
        decisions[2] = "no_review"
        self.write_labels("labels-model-b.json", decisions, complete=True)
        self.write_json(
            self.dataset / "manifest.json",
            {
                "artifacts": [
                    self.artifact("tara", "tara.json"),
                    self.artifact("architecture", "architecture.json"),
                    self.artifact("changes", "changes.json"),
                ],
                "raw_records": [self.artifact("raw", "raw.json")],
                "derived_records": [self.artifact("derived", "derived.json")],
            },
        )
        self.config = self.root / "config.json"
        self.write_json(self.config, {"inventory_mode": "open"})

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    @staticmethod
    def write_json(path: Path, value: object) -> None:
        path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

    def artifact(self, name: str, path: str) -> dict[str, str]:
        import hashlib

        return {
            "artifact": name,
            "path": path,
            "sha256": hashlib.sha256((self.dataset / path).read_bytes()).hexdigest(),
        }

    def write_labels(
        self, name: str, decisions: list[str], complete: bool = False
    ) -> None:
        document: dict[str, object] = {
            "labels": [
                {"case_id": case_id, "decision": decision}
                for case_id, decision in zip(self.cases, decisions)
            ]
        }
        if complete:
            document["annotation"] = {
                "annotated_at": "2026-12-01T00:00:00Z",
                "prompt_sha256": "prompt-fixture",
                "temperature": 0,
            }
            document["model"] = {"id": f"model-{name}"}
        self.write_json(self.dataset / name, document)

    def seal(self, dual: bool = True) -> int:
        arguments = [
            "seal",
            "--dataset",
            str(self.dataset),
            "--labels-a",
            str(self.dataset / "labels-model-a.json"),
            "--reference",
            str(self.dataset / "reference.json"),
            "--sealed-at",
            "2026-12-15T00:00:00Z",
            "--sealed-by",
            "test annotator",
        ]
        if dual:
            arguments.extend(
                ["--labels-b", str(self.dataset / "labels-model-b.json")]
            )
        return main(arguments)

    def run_evaluation(self, output: Path, regression: bool = False) -> tuple[int, str]:
        arguments = [
            "run",
            "--dataset",
            str(self.dataset),
            "--config",
            str(self.config),
            "--output-directory",
            str(output),
        ]
        if regression:
            regression_changes = self.root / "regression.json"
            self.write_json(
                regression_changes, {"changes": [{"change_id": self.change_ids[0]}]}
            )
            arguments.extend(["--regression-changes", str(regression_changes)])

        def reviewer(argv: list[str]) -> int:
            destination = Path(argv[argv.index("--output") + 1])
            report = {
                "recommendations": [
                    {
                        "change_id": change_id,
                        "decision": "review_required",
                        "evidence": {
                            "source": {"name": "deterministic fixture"},
                            "matched_components": [{"component_id": "COMP-1"}],
                        },
                    }
                    for change_id in self.change_ids
                ]
            }
            self.write_json(destination, report)
            return 0

        stderr = io.StringIO()
        with (
            patch("experiments.evaluation.run_evaluation.cli.main", side_effect=reviewer),
            redirect_stderr(stderr),
        ):
            status = main(arguments)
        return status, stderr.getvalue()

    def test_seal_tampering_is_rejected_without_output(self) -> None:
        self.assertEqual(self.seal(), 0)
        document = json.loads(
            (self.dataset / "labels-model-a.json").read_text(encoding="utf-8")
        )
        document["labels"][0]["decision"] = "no_review"
        self.write_json(self.dataset / "labels-model-a.json", document)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output)

        self.assertEqual(status, 2)
        self.assertIn("hash mismatch", stderr)
        self.assertFalse(output.exists())

    def test_run_is_deterministic_and_writes_complete_audit_pack(self) -> None:
        self.assertEqual(self.seal(), 0)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output, regression=True)

        self.assertEqual(status, 0, stderr)
        expected = {
            "report.json",
            "report-second.json",
            "metrics.json",
            "per-case.md",
            "agreement.json",
            "evidence-review.json",
            "manifest.json",
        }
        self.assertEqual({path.name for path in output.iterdir()}, expected)
        self.assertEqual(
            (output / "report.json").read_bytes(),
            (output / "report-second.json").read_bytes(),
        )
        manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["determinism"]["byte_identical"])
        self.assertFalse(manifest["historical_experiment_seal_claimed"])
        for name in (
            "config",
            "changes",
            "reference",
            "mapping",
            "seal",
            "labels_a",
            "labels_b",
            "tara",
            "architecture",
            "regression_changes",
        ):
            self.assertEqual(len(manifest["inputs"][name]["sha256"]), 64)
        metrics = json.loads((output / "metrics.json").read_text(encoding="utf-8"))
        self.assertEqual(set(metrics["by_sample_group"]), {"regression", "new"})
        review = json.loads(
            (output / "evidence-review.json").read_text(encoding="utf-8")
        )
        self.assertEqual(review["predicted_review_required"], 12)
        self.assertEqual(len(review["cases"]), 10)
        for case in review["cases"]:
            self.assertIsNone(case["semantic_supported"])
            self.assertIsNone(case["reviewer"])
            self.assertIsNone(case["reviewed_at"])
            self.assertEqual(case["status"], "pending_human_review")
            self.assertTrue(case["structural_support"])
            self.assertEqual(len(case["evidence_sha256"]), 64)

    def test_dual_agreement_values_confusion_and_adjudication(self) -> None:
        self.cases = self.cases[:4]
        self.change_ids = self.change_ids[:4]
        decisions_a = ["review_required", "review_required", "no_review", "undecidable"]
        decisions_b = ["review_required", "no_review", "no_review", "undecidable"]
        self.write_labels("labels-model-a.json", decisions_a)
        self.write_labels("labels-model-b.json", decisions_b)
        self.write_json(
            self.dataset / "reference.json",
            {
                "reference": [
                    {
                        "case_id": case_id,
                        "decision": "review_required",
                        "adjudicated": index == 1,
                        "note": "Resolved disagreement",
                    }
                    for index, case_id in enumerate(self.cases)
                ]
            },
        )

        self.assertEqual(self.seal(), 0)

        agreement = json.loads(
            (self.dataset / "labels" / "agreement.json").read_text(encoding="utf-8")
        )
        self.assertEqual(agreement["raw_agreement"], 0.75)
        # p_o=.75 and p_e=(2*1 + 1*2 + 1*1)/16=.3125.
        self.assertAlmostEqual(agreement["cohen_kappa"], (0.75 - 0.3125) / 0.6875)
        self.assertEqual(len(agreement["kappa_bootstrap_95"]), 2)
        self.assertEqual(agreement["bootstrap"]["seed"], 7)
        self.assertEqual(
            agreement["confusion_matrix"]["review_required->no_review"], 1
        )
        self.assertEqual(
            agreement["confusion_matrix"]["review_required->review_required"], 1
        )
        self.assertEqual(agreement["adjudicated_count"], 1)
        self.assertEqual(agreement["disagreements"][0]["case_id"], "CASE-002")
        self.assertEqual(
            agreement["disagreements"][0]["adjudicated"], "review_required"
        )

    def test_single_annotation_is_descriptive(self) -> None:
        self.assertEqual(self.seal(dual=False), 0)
        agreement = json.loads(
            (self.dataset / "labels" / "agreement.json").read_text(encoding="utf-8")
        )
        self.assertEqual(agreement["status"], "single_annotator_descriptive")
        self.assertIsNone(agreement["cohen_kappa"])
        self.assertNotIn("disagreements", agreement)

        output = self.root / "single-results"
        status, stderr = self.run_evaluation(output)
        self.assertEqual(status, 0, stderr)
        self.assertEqual(
            json.loads((output / "agreement.json").read_text(encoding="utf-8"))[
                "status"
            ],
            "single_annotator_descriptive",
        )

    def test_missing_historical_model_metadata_is_explicit(self) -> None:
        self.write_labels("labels-model-a.json", ["review_required"] * 12)
        self.write_labels("labels-model-b.json", ["review_required"] * 12)

        self.assertEqual(self.seal(), 0)

        agreement = json.loads(
            (self.dataset / "labels" / "agreement.json").read_text(encoding="utf-8")
        )
        self.assertFalse(agreement["metadata_complete"])
        self.assertEqual(
            agreement["metadata_status"], "missing_historical_metadata"
        )
        self.assertEqual(
            agreement["annotations"]["a"]["missing_metadata"],
            ["model_id", "prompt_hash", "temperature", "date"],
        )

    def test_nonempty_output_directory_is_never_overwritten(self) -> None:
        self.assertEqual(self.seal(), 0)
        output = self.root / "results"
        output.mkdir()
        existing = output / "keep.txt"
        existing.write_text("do not replace", encoding="utf-8")

        status, stderr = self.run_evaluation(output)

        self.assertEqual(status, 2)
        self.assertIn("must not exist or must be empty", stderr)
        self.assertEqual(existing.read_text(encoding="utf-8"), "do not replace")
        self.assertEqual(list(output.iterdir()), [existing])


if __name__ == "__main__":
    unittest.main()
