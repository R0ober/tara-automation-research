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

    def run_evaluation(
        self,
        output: Path,
        regression: bool = False,
        reviewer_behavior: str = "success",
    ) -> tuple[int, str]:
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
            if reviewer_behavior == "fail":
                return 7
            destination = Path(argv[argv.index("--output") + 1])
            if reviewer_behavior == "incomplete":
                self.write_json(destination, {})
                return 0

            def input_path(option: str) -> Path:
                return Path(argv[argv.index(option) + 1])

            config = json.loads(input_path("--config").read_text(encoding="utf-8"))
            changes = json.loads(input_path("--changes").read_text(encoding="utf-8"))
            tara = json.loads(input_path("--tara").read_text(encoding="utf-8"))
            architecture = json.loads(
                input_path("--architecture").read_text(encoding="utf-8")
            )
            self.assertEqual(config, {"inventory_mode": "open"})
            self.assertEqual(tara, {"tara": "fixture"})
            self.assertEqual(architecture, {"architecture": "fixture"})
            report = {
                "recommendations": [
                    {
                        "change_id": item["change_id"],
                        "decision": "review_required",
                        "evidence": {
                            "source": {"name": "deterministic fixture"},
                            "matched_components": [{"component_id": "COMP-1"}],
                        },
                    }
                    for item in changes["changes"]
                ]
            }
            if (
                reviewer_behavior == "different"
                and destination.name == "report-second.json"
            ):
                report["recommendations"][0]["decision"] = "no_review"
            self.write_json(destination, report)
            return 0

        stderr = io.StringIO()
        with (
            patch("experiments.evaluation.run_evaluation.cli.main", side_effect=reviewer),
            redirect_stderr(stderr),
        ):
            status = main(arguments)
        return status, stderr.getvalue()

    def test_unknown_reference_decision_is_rejected_before_sealing(self) -> None:
        reference_path = self.dataset / "reference.json"
        reference = json.loads(reference_path.read_text(encoding="utf-8"))
        reference["reference"][0]["decision"] = "perhaps"
        self.write_json(reference_path, reference)
        stderr = io.StringIO()

        with redirect_stderr(stderr):
            status = self.seal()

        self.assertEqual(status, 2)
        self.assertIn("Unknown decision for reference case CASE-001", stderr.getvalue())
        self.assertFalse((self.dataset / "labels" / "seal.json").exists())

    def test_invalid_json_is_rejected_by_seal(self) -> None:
        (self.dataset / "reference.json").write_text("{not json", encoding="utf-8")
        stderr = io.StringIO()

        with redirect_stderr(stderr):
            status = self.seal()

        self.assertEqual(status, 2)
        self.assertIn("Invalid JSON", stderr.getvalue())
        self.assertFalse((self.dataset / "labels" / "seal.json").exists())

    def test_missing_json_input_is_rejected_by_seal(self) -> None:
        (self.dataset / "reference.json").unlink()
        stderr = io.StringIO()

        with redirect_stderr(stderr):
            status = self.seal()

        self.assertEqual(status, 2)
        self.assertIn("Reference is not a file", stderr.getvalue())
        self.assertFalse((self.dataset / "labels" / "seal.json").exists())

    def test_reference_case_ids_must_match_label_case_ids(self) -> None:
        reference_path = self.dataset / "reference.json"
        original = json.loads(reference_path.read_text(encoding="utf-8"))
        scenarios = {
            "missing": original["reference"][:-1],
            "extra": original["reference"]
            + [
                {
                    "case_id": "CASE-EXTRA",
                    "decision": "review_required",
                    "adjudicated": False,
                    "note": "",
                }
            ],
        }
        for scenario, entries in scenarios.items():
            with self.subTest(scenario=scenario):
                self.write_json(reference_path, {"reference": entries})
                stderr = io.StringIO()

                with redirect_stderr(stderr):
                    status = self.seal()

                self.assertEqual(status, 2)
                self.assertIn("case IDs", stderr.getvalue())
                self.assertFalse((self.dataset / "labels" / "seal.json").exists())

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

    def test_dataset_manifest_artifact_tampering_is_not_published(self) -> None:
        self.assertEqual(self.seal(), 0)
        manifest_path = self.dataset / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["artifacts"][0]["sha256"] = "0" * 64
        self.write_json(manifest_path, manifest)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output)

        self.assertEqual(status, 2)
        self.assertIn("Dataset artifact hash mismatch: tara.json", stderr)
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])

    def test_manifest_without_changes_artifact_is_not_published(self) -> None:
        self.assertEqual(self.seal(), 0)
        manifest_path = self.dataset / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["artifacts"] = [
            artifact
            for artifact in manifest["artifacts"]
            if artifact["artifact"] != "changes"
        ]
        self.write_json(manifest_path, manifest)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output)

        self.assertEqual(status, 2)
        self.assertIn("changes", stderr.lower())
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])

    def test_raw_record_outside_dataset_is_not_published(self) -> None:
        self.assertEqual(self.seal(), 0)
        self.write_json(self.root / "outside.json", {"record": "outside"})
        manifest_path = self.dataset / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["raw_records"] = [self.artifact("raw", "../outside.json")]
        self.write_json(manifest_path, manifest)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output)

        self.assertEqual(status, 2)
        self.assertIn(
            "Dataset artifact escapes its base directory: ../outside.json", stderr
        )
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])

    def test_changes_path_must_match_dataset_manifest(self) -> None:
        self.assertEqual(self.seal(), 0)
        self.write_json(
            self.dataset / "alternate-changes.json",
            {"changes": [{"change_id": value} for value in self.change_ids]},
        )
        manifest_path = self.dataset / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for artifact in manifest["artifacts"]:
            if artifact["artifact"] == "changes":
                artifact.update(self.artifact("changes", "alternate-changes.json"))
        self.write_json(manifest_path, manifest)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output)

        self.assertEqual(status, 2)
        self.assertIn("Changes path differs from the dataset manifest", stderr)
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])

    def test_unsafe_seal_relative_paths_are_not_published(self) -> None:
        outside = self.root / "labels-model-a.json"
        outside.write_bytes((self.dataset / "labels-model-a.json").read_bytes())
        unsafe_paths = (
            str(self.dataset / "labels-model-a.json"),
            "../labels-model-a.json",
        )
        for index, unsafe_path in enumerate(unsafe_paths):
            with self.subTest(relative_path=unsafe_path):
                self.assertEqual(self.seal(), 0)
                seal_path = self.dataset / "labels" / "seal.json"
                seal = json.loads(seal_path.read_text(encoding="utf-8"))
                seal["files"]["labels_a"]["relative_path"] = unsafe_path
                self.write_json(seal_path, seal)
                output = self.root / f"results-{index}"

                status, stderr = self.run_evaluation(output)

                self.assertEqual(status, 2)
                self.assertTrue(
                    any(
                        message in stderr
                        for message in ("escapes dataset", "Unsafe sealed path")
                    ),
                    stderr,
                )
                self.assertFalse(output.exists())
                self.assertEqual(
                    list(output.parent.glob(f".results-{index}.*.tmp")), []
                )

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
        self.assertNotIn(str(self.root), json.dumps(manifest))
        self.assertEqual(manifest["path_base"], "dataset")
        for record in manifest["inputs"].values():
            self.assertTrue((self.dataset / record["path"]).is_file())
        agreement = json.loads((output / "agreement.json").read_text(encoding="utf-8"))
        self.assertEqual(agreement["path_base"], "dataset")
        for path in agreement["runs"]:
            self.assertTrue((self.dataset / path).is_file())
        seal = json.loads((self.dataset / "labels" / "seal.json").read_text())
        self.assertNotIn("absolute_path", json.dumps(seal))
        self.assertNotIn(str(self.root), json.dumps(seal))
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

    def test_git_provenance_is_sampled_before_staging(self) -> None:
        self.assertEqual(self.seal(), 0)
        output = self.root / "results"

        def provenance() -> tuple[str, bool]:
            self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])
            return "fixture-commit", False

        with patch(
            "experiments.evaluation.run_evaluation._git_provenance",
            side_effect=provenance,
        ):
            status, stderr = self.run_evaluation(output)

        self.assertEqual(status, 0, stderr)
        manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["tool_commit"], "fixture-commit")
        self.assertFalse(manifest["working_tree_dirty"])

    def test_nondeterministic_reviewer_reports_are_not_published(self) -> None:
        self.assertEqual(self.seal(), 0)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output, reviewer_behavior="different")

        self.assertEqual(status, 2)
        self.assertIn("Determinism check failed: reviewer reports differ", stderr)
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])

    def test_reviewer_failure_is_not_published(self) -> None:
        self.assertEqual(self.seal(), 0)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output, reviewer_behavior="fail")

        self.assertEqual(status, 2)
        self.assertIn("Reviewer failed while producing report.json (exit 7)", stderr)
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])

    def test_incomplete_reviewer_report_is_not_published(self) -> None:
        self.assertEqual(self.seal(), 0)
        output = self.root / "results"

        status, stderr = self.run_evaluation(output, reviewer_behavior="incomplete")

        self.assertEqual(status, 2)
        self.assertIn("Report requires a 'recommendations' array", stderr)
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])

    def test_empty_output_directory_receives_complete_audit_pack(self) -> None:
        self.assertEqual(self.seal(), 0)
        output = self.root / "results"
        output.mkdir()

        status, stderr = self.run_evaluation(output)

        self.assertEqual(status, 0, stderr)
        self.assertTrue(output.is_dir())
        self.assertEqual(
            {path.name for path in output.iterdir()},
            {
                "report.json",
                "report-second.json",
                "metrics.json",
                "per-case.md",
                "agreement.json",
                "evidence-review.json",
                "manifest.json",
            },
        )
        self.assertEqual(list(output.parent.glob(".results.*.tmp")), [])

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
