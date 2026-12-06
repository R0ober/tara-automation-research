"""Command-line interface for the TARA maintenance baseline."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import uuid
from pathlib import Path
from typing import Sequence

from .baseline import InputError, evaluate_changes, load_json
from .config import (
    PROJECT_ROOT,
    find_config_path,
    load_config,
    resolve_path,
)
from .enrichment import load_enrichment
from .review import build_reviewed_tara


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tara-maintenance",
        description="Decide whether vulnerability or component changes require TARA review.",
    )
    parser.add_argument(
        "--config",
        help="Configuration JSON; defaults to TARA_MAINTENANCE_CONFIG or config/maintenance.json",
    )
    parser.add_argument("--tara", help="Existing TARA JSON file; overrides the config")
    parser.add_argument(
        "--architecture", help="Reference item architecture JSON file; overrides the config"
    )
    parser.add_argument("--changes", help="Change-event JSON file; overrides the config")
    parser.add_argument(
        "--tara-output",
        help="Write the original TARA plus a maintenance_review overlay; never edits in place",
    )
    parser.add_argument(
        "--inventory-mode",
        choices=("open", "closed"),
        help="Inventory completeness assumption; overrides the config (default: open)",
    )
    enrichment = parser.add_argument_group("enrichment")
    enrichment.add_argument("--kev-previous", help="Previous frozen KEV catalogue CSV")
    enrichment.add_argument("--kev", help="Current frozen KEV catalogue CSV")
    enrichment.add_argument("--epss", help="Frozen EPSS score file (CSV or CSV.GZ)")
    enrichment.add_argument("--attack-bundle", help="ATT&CK STIX bundle")
    enrichment.add_argument("--cwe-capec", help="Derived CWE to CAPEC mapping table")
    enrichment.add_argument("--capec-attack", help="Derived CAPEC to ATT&CK mapping table")
    enrichment.add_argument(
        "--enrichment-retrieved-at",
        help="Retrieval date (YYYY-MM-DD) recorded for current enrichment snapshots",
    )
    enrichment.add_argument(
        "--kev-previous-retrieved-at",
        help="Retrieval date (YYYY-MM-DD) recorded for the previous KEV snapshot",
    )
    enrichment.add_argument(
        "--enrichment-manifest",
        help="Dataset manifest used to verify enrichment artifact hashes",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--output", help="Write the report to this file; overrides the config")
    output.add_argument(
        "--stdout", action="store_true", help="Write to standard output, ignoring output_path"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config_path = find_config_path(args.config)
        config = load_config(config_path) if config_path else {}
        tara_path = _resolve_setting(args.tara, config.get("tara_path"))
        architecture_path = _resolve_setting(
            args.architecture, config.get("architecture_path")
        )
        changes_path = _resolve_setting(args.changes, config.get("changes_path"))
        missing = [
            name
            for name, value in (
                ("--tara", tara_path),
                ("--architecture", architecture_path),
                ("--changes", changes_path),
            )
            if value is None
        ]
        if missing:
            raise InputError(
                f"Missing {', '.join(missing)}. Pass the option or configure the "
                "corresponding path in config/maintenance.json."
            )
        assert tara_path is not None
        assert architecture_path is not None
        assert changes_path is not None

        output_path = _resolve_setting(args.output, config.get("output_path"))
        tara_output = _resolve_setting(args.tara_output, None) if args.tara_output else None
        input_paths = {tara_path, architecture_path, changes_path}
        report_path = (
            output_path
            if not args.stdout and output_path is not None and str(output_path) != "-"
            else None
        )
        if report_path in input_paths:
            raise InputError("--output must not overwrite an input file")
        if tara_output is not None:
            if tara_output in input_paths:
                raise InputError("--tara-output must not overwrite an input file")
            if report_path is not None and tara_output == report_path:
                raise InputError("--output and --tara-output must be different files")

        enrichment_paths = {
            "kev_previous": _resolve_setting(args.kev_previous, config.get("kev_previous_path")),
            "kev": _resolve_setting(args.kev, config.get("kev_path")),
            "epss": _resolve_setting(args.epss, config.get("epss_path")),
            "attack_bundle": _resolve_setting(args.attack_bundle, config.get("attack_bundle_path")),
            "cwe_capec": _resolve_setting(args.cwe_capec, config.get("cwe_capec_path")),
            "capec_attack": _resolve_setting(args.capec_attack, config.get("capec_attack_path")),
        }
        enrichment = load_enrichment(
            enrichment_paths,
            retrieved_at=(
                args.enrichment_retrieved_at
                or config.get("enrichment_retrieved_at")
                or ""
            ),
            previous_retrieved_at=(
                args.kev_previous_retrieved_at
                or config.get("kev_previous_retrieved_at")
            ),
            manifest_path=_resolve_setting(
                args.enrichment_manifest,
                config.get("enrichment_manifest_path"),
            ),
        )

        tara = load_json(tara_path)
        report = evaluate_changes(
            tara,
            load_json(architecture_path),
            load_json(changes_path),
            inventory_mode=args.inventory_mode or config.get("inventory_mode") or "open",
            enrichment=enrichment,
        )
        rendered = _render_json(report, "maintenance report")
        if report_path is not None:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        if tara_output is not None:
            reviewed_tara = build_reviewed_tara(tara, report)
            _write_overlay(tara_output, _render_json(reviewed_tara, "reviewed TARA"))
    except (InputError, OSError, UnicodeError) as exc:
        print(f"tara-maintenance: {exc}", file=sys.stderr)
        return 2
    return 0


def _render_json(document: object, description: str) -> str:
    try:
        return (
            json.dumps(document, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        )
    except ValueError as exc:
        raise InputError(f"Cannot render {description} as strict JSON: {exc}") from exc


def _write_overlay(path: Path, rendered: str) -> None:
    """Write an overlay completely beside its target before replacing it."""

    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        mode = None
    temporary_path: Path | None = None
    try:
        for _ in range(100):
            candidate = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
            try:
                descriptor = os.open(
                    candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666
                )
            except FileExistsError:
                continue
            temporary_path = candidate
            break
        else:
            raise FileExistsError(f"Cannot create a unique temporary overlay for {path}")
        os.close(descriptor)
        temporary_path.write_text(rendered, encoding="utf-8")
        if mode is not None:
            temporary_path.chmod(mode)
        os.replace(temporary_path, path)
    except (OSError, UnicodeError):
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except OSError:
                pass
        raise


def _resolve_setting(cli_value: str | None, config_value: str | None) -> Path | None:
    value = cli_value or config_value
    if not value:
        return None
    if value == "-":
        return Path("-")
    base_directory = Path.cwd() if cli_value else PROJECT_ROOT
    return resolve_path(value, base_directory)


def entrypoint() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    entrypoint()
