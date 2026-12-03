from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tara_maintenance import cli

MAINTENANCE_DIR = Path(__file__).resolve().parents[1]


class CommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tara = {
            "tara_metadata": {
                "document_id": "TARA-CLI",
                "version": "1",
                "item_id": "ITEM-CLI",
            },
            "threat_scenarios_and_attack_trees": [],
        }
        self.architecture = {
            "item_definition": {"item_id": "ITEM-CLI"},
            "components": [{"component_id": "COMP-1", "name": "Controller"}],
        }
        self.changes = {
            "changes": [
                {
                    "change_id": "VULN-CLI",
                    "type": "vulnerability",
                    "cve_id": "CVE-2026-0001",
                    "affected_components": ["COMP-1"],
                    "source": "CLI unit test",
                }
            ]
        }

    def run_cli(
        self,
        input_dir: Path,
        output: Path,
        tara_output: Path | None = None,
        inventory_mode: str | None = None,
    ) -> subprocess.CompletedProcess:
        paths = {
            "tara": self.tara,
            "architecture": self.architecture,
            "changes": self.changes,
        }
        for name, document in paths.items():
            (input_dir / f"{name}.json").write_text(
                json.dumps(document), encoding="utf-8"
            )
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(MAINTENANCE_DIR / "src")
        command = [
            sys.executable,
            "-m",
            "tara_maintenance",
            "--tara",
            str(input_dir / "tara.json"),
            "--architecture",
            str(input_dir / "architecture.json"),
            "--changes",
            str(input_dir / "changes.json"),
            "--output",
            str(output),
        ]
        if tara_output:
            command.extend(("--tara-output", str(tara_output)))
        if inventory_mode is not None:
            command.extend(("--inventory-mode", inventory_mode))
        return subprocess.run(
            command,
            cwd=MAINTENANCE_DIR,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )

    def run_main(
        self,
        input_dir: Path,
        output: Path,
        tara_output: Path | None = None,
    ) -> tuple[int, str]:
        for name, document in (
            ("tara", self.tara),
            ("architecture", self.architecture),
            ("changes", self.changes),
        ):
            (input_dir / f"{name}.json").write_text(
                json.dumps(document), encoding="utf-8"
            )
        arguments = [
            "--tara",
            str(input_dir / "tara.json"),
            "--architecture",
            str(input_dir / "architecture.json"),
            "--changes",
            str(input_dir / "changes.json"),
            "--output",
            str(output),
        ]
        if tara_output is not None:
            arguments.extend(("--tara-output", str(tara_output)))
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = cli.main(arguments)
        return status, stderr.getvalue()

    def test_cli_writes_machine_readable_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"

            completed = self.run_cli(input_dir, output)

            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout, "")
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["recommendations"][0]["decision"], "review_required")
            self.assertEqual(report["summary"]["review_required"], 1)

    def test_nonfinite_report_is_controlled_error_for_file_and_stdout(self) -> None:
        for use_stdout in (False, True):
            with self.subTest(use_stdout=use_stdout):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    input_dir = Path(temporary_directory)
                    output = input_dir / "report.json"
                    for name, document in (
                        ("tara", self.tara),
                        ("architecture", self.architecture),
                        ("changes", self.changes),
                    ):
                        (input_dir / f"{name}.json").write_text(
                            json.dumps(document), encoding="utf-8"
                        )
                    arguments = [
                        "--tara",
                        str(input_dir / "tara.json"),
                        "--architecture",
                        str(input_dir / "architecture.json"),
                        "--changes",
                        str(input_dir / "changes.json"),
                    ]
                    if use_stdout:
                        arguments.append("--stdout")
                    else:
                        arguments.extend(("--output", str(output)))
                    invalid_report = {"component_change": {"score": float("nan")}}
                    stdout = io.StringIO()
                    stderr = io.StringIO()

                    with (
                        patch.object(cli, "evaluate_changes", return_value=invalid_report),
                        redirect_stderr(stderr),
                        redirect_stdout(stdout),
                    ):
                        status = cli.main(arguments)

                    self.assertEqual(status, 2)
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertIn("strict JSON", stderr.getvalue())
                    self.assertNotIn("Traceback", stderr.getvalue())
                    self.assertNotIn("success", stderr.getvalue().lower())
                    self.assertFalse(output.exists())

    def test_new_report_and_overlay_have_matching_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            tara_output = input_dir / "reviewed-tara.json"

            status, stderr = self.run_main(input_dir, output, tara_output)

            self.assertEqual(status, 0, stderr)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(tara_output.stat().st_mode), 0o644)

    def test_umask_is_applied_to_new_report_and_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            tara_output = input_dir / "reviewed-tara.json"

            previous_umask = os.umask(0o077)
            try:
                status, stderr = self.run_main(input_dir, output, tara_output)
            finally:
                os.umask(previous_umask)

            self.assertEqual(status, 0, stderr)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(tara_output.stat().st_mode), 0o600)

    def test_replacing_overlay_preserves_existing_permissions(self) -> None:
        for mode in (0o600, 0o640):
            with self.subTest(mode=oct(mode)):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    input_dir = Path(temporary_directory)
                    output = input_dir / "report.json"
                    tara_output = input_dir / "reviewed-tara.json"
                    tara_output.write_text('{"previous": true}\n', encoding="utf-8")
                    tara_output.chmod(mode)

                    status, stderr = self.run_main(input_dir, output, tara_output)

                    self.assertEqual(status, 0, stderr)
                    self.assertEqual(stat.S_IMODE(tara_output.stat().st_mode), mode)

    def test_invalid_inventory_mode_is_an_argparse_error_without_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"

            completed = self.run_cli(input_dir, output, inventory_mode="hybrid")

            self.assertEqual(completed.returncode, 2)
            self.assertIn("invalid choice", completed.stderr)
            self.assertNotIn("Traceback", completed.stderr)
            self.assertEqual(completed.stdout, "")
            self.assertFalse(output.exists())

    def test_report_and_overlay_cannot_resolve_to_same_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            same_output = input_dir / "unused" / ".." / "report.json"

            completed = self.run_cli(input_dir, output, tara_output=same_output)

            self.assertEqual(completed.returncode, 2)
            self.assertIn("must be different files", completed.stderr)
            self.assertNotIn("Traceback", completed.stderr)
            self.assertFalse(output.exists())

    def test_same_report_and_overlay_is_rejected_before_evaluation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"

            with patch.object(cli, "evaluate_changes") as evaluate:
                status, stderr = self.run_main(input_dir, output, output)

            self.assertEqual(status, 2)
            self.assertIn("must be different files", stderr)
            evaluate.assert_not_called()
            self.assertFalse(output.exists())

    def test_cli_refuses_to_overwrite_input_tara(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            tara_path = input_dir / "tara.json"
            output = input_dir / "report.json"

            completed = self.run_cli(input_dir, output, tara_output=tara_path)

            self.assertEqual(completed.returncode, 2)
            self.assertIn("must not overwrite", completed.stderr)
            self.assertEqual(json.loads(tara_path.read_text(encoding="utf-8")), self.tara)

    def test_report_output_cannot_overwrite_changes_input(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            changes_path = input_dir / "changes.json"

            completed = self.run_cli(input_dir, changes_path)

            self.assertEqual(completed.returncode, 2)
            self.assertIn("must not overwrite", completed.stderr)
            self.assertEqual(
                json.loads(changes_path.read_text(encoding="utf-8")), self.changes
            )

    def test_tara_output_cannot_overwrite_architecture_input(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            architecture_path = input_dir / "architecture.json"

            completed = self.run_cli(
                input_dir,
                input_dir / "report.json",
                tara_output=architecture_path,
            )

            self.assertEqual(completed.returncode, 2)
            self.assertEqual(
                json.loads(architecture_path.read_text(encoding="utf-8")),
                self.architecture,
            )

    def test_cli_reports_invalid_json_and_does_not_create_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            for name, document in (
                ("tara", self.tara),
                ("architecture", self.architecture),
            ):
                (input_dir / f"{name}.json").write_text(
                    json.dumps(document), encoding="utf-8"
                )
            (input_dir / "changes.json").write_text("{", encoding="utf-8")
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(MAINTENANCE_DIR / "src")

            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tara_maintenance",
                    "--tara",
                    str(input_dir / "tara.json"),
                    "--architecture",
                    str(input_dir / "architecture.json"),
                    "--changes",
                    str(input_dir / "changes.json"),
                    "--output",
                    str(output),
                ],
                cwd=MAINTENANCE_DIR,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )

            self.assertEqual(completed.returncode, 2)
            self.assertIn("Cannot load JSON", completed.stderr)
            self.assertEqual(completed.stdout, "")
            self.assertFalse(output.exists())

    def test_malformed_tara_returns_input_error_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            self.tara["tara_metadata"] = ["invalid"]

            completed = self.run_cli(input_dir, output)

            self.assertEqual(completed.returncode, 2)
            self.assertIn("tara_metadata", completed.stderr)
            self.assertNotIn("Traceback", completed.stderr)
            self.assertEqual(completed.stdout, "")
            self.assertFalse(output.exists())


    def test_dual_output_validation_error_creates_neither_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            tara_output = input_dir / "reviewed-tara.json"
            self.changes["changes"][0]["configurations"] = []
            self.changes["changes"][0]["affected_cpes"] = [
                "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*:*"
            ]

            completed = self.run_cli(input_dir, output, tara_output)

            self.assertEqual(completed.returncode, 2)
            self.assertIn("mixes legacy fields", completed.stderr)
            self.assertFalse(output.exists())
            self.assertFalse(tara_output.exists())

    def test_dual_output_overlay_error_preserves_complete_report_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            tara_output = input_dir / "reviewed-tara.json"
            self.tara["maintenance_review"] = {"existing": True}

            completed = self.run_cli(input_dir, output, tara_output)

            self.assertEqual(completed.returncode, 2)
            self.assertIn("already contains maintenance_review", completed.stderr)
            self.assertFalse(tara_output.exists())
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total"], 1)
            self.assertEqual(report["recommendations"][0]["change_id"], "VULN-CLI")

    def test_nonfinite_original_tara_preserves_report_without_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            tara_output = input_dir / "reviewed-tara.json"
            self.tara["unvalidated_metric"] = float("nan")

            completed = self.run_cli(input_dir, output, tara_output)

            self.assertEqual(completed.returncode, 2)
            self.assertEqual(completed.stdout, "")
            self.assertIn("strict JSON", completed.stderr)
            self.assertNotIn("Traceback", completed.stderr)
            self.assertNotIn("success", completed.stderr.lower())
            self.assertFalse(tara_output.exists())
            rendered_report = output.read_text(encoding="utf-8")
            self.assertNotIn("NaN", rendered_report)
            report = json.loads(rendered_report)
            self.assertEqual(report["summary"]["total"], 1)
            self.assertEqual(report["recommendations"][0]["change_id"], "VULN-CLI")
            self.assertEqual(list(input_dir.glob(f".{tara_output.name}.*.tmp")), [])

    def test_report_write_failure_returns_error_without_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_dir = Path(temporary_directory)
            output = input_dir / "report.json"
            tara_output = input_dir / "reviewed-tara.json"
            original_write_text = Path.write_text

            def fail_report_write(
                path: Path, data: str, *args: object, **kwargs: object
            ) -> int:
                if path == output:
                    raise OSError("induced report write failure")
                return original_write_text(path, data, *args, **kwargs)

            with patch.object(Path, "write_text", new=fail_report_write):
                status, stderr = self.run_main(input_dir, output, tara_output)

            self.assertEqual(status, 2)
            self.assertIn("induced report write failure", stderr)
            self.assertNotIn("success", stderr.lower())
            self.assertFalse(tara_output.exists())

    def test_overlay_write_failures_preserve_report_and_complete_target(self) -> None:
        original_write_text = Path.write_text
        for failure_kind in ("write", "replace"):
            for target_exists in (False, True):
                with self.subTest(failure_kind=failure_kind, target_exists=target_exists):
                    with tempfile.TemporaryDirectory() as temporary_directory:
                        input_dir = Path(temporary_directory)
                        output = input_dir / "report.json"
                        tara_output = input_dir / "reviewed-tara.json"
                        previous_overlay = '{"previous": "complete overlay"}\n'
                        if target_exists:
                            tara_output.write_text(previous_overlay, encoding="utf-8")

                        def fail_temporary_write(
                            path: Path, data: str, *args: object, **kwargs: object
                        ) -> int:
                            if path.name.startswith(f".{tara_output.name}."):
                                raise OSError("induced overlay temporary-write failure")
                            if path == tara_output:
                                raise AssertionError("overlay target written directly")
                            return original_write_text(path, data, *args, **kwargs)

                        if failure_kind == "write":
                            with patch.object(
                                Path, "write_text", new=fail_temporary_write
                            ):
                                status, stderr = self.run_main(
                                    input_dir, output, tara_output
                                )
                        else:
                            with patch.object(
                                cli.os,
                                "replace",
                                side_effect=OSError("induced overlay replace failure"),
                            ):
                                status, stderr = self.run_main(
                                    input_dir, output, tara_output
                                )

                        self.assertEqual(status, 2)
                        self.assertIn("induced overlay", stderr)
                        report = json.loads(output.read_text(encoding="utf-8"))
                        self.assertEqual(report["summary"]["total"], 1)
                        self.assertEqual(
                            report["recommendations"][0]["change_id"], "VULN-CLI"
                        )
                        if target_exists:
                            self.assertEqual(
                                tara_output.read_text(encoding="utf-8"), previous_overlay
                            )
                        else:
                            self.assertFalse(tara_output.exists())
                        self.assertEqual(
                            list(input_dir.glob(f".{tara_output.name}.*.tmp")), []
                        )


if __name__ == "__main__":
    unittest.main()
