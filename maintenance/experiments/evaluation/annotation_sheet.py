"""Migrate completed annotation sheets and convert them to sealable labels."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

DECISIONS = {"review_required", "no_review", "undecidable"}


class SheetError(ValueError):
    pass


def load_sheet(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("cases"), list):
        raise SheetError(f"Annotation sheet requires a 'cases' array: {path}")
    seen: set[str] = set()
    for index, case in enumerate(payload["cases"]):
        if not isinstance(case, dict) or not isinstance(case.get("case_id"), str):
            raise SheetError(f"Sheet case {index} requires a case_id: {path}")
        if case["case_id"] in seen:
            raise SheetError(f"Duplicate sheet case {case['case_id']}: {path}")
        if not isinstance(case.get("label"), dict):
            raise SheetError(f"Sheet case {case['case_id']} requires a label object")
        seen.add(case["case_id"])
    return payload


def migrate_sheet(sheet: dict[str, Any], pack: dict[str, Any]) -> dict[str, Any]:
    old_cases = {case["case_id"]: case for case in sheet["cases"]}
    pack_cases = {case["case_id"]: case for case in pack["cases"]}
    if set(old_cases) != set(pack_cases):
        raise SheetError("Completed sheet and blind pack contain different case IDs")
    migrated = dict(pack)
    for key in ("annotation", "model"):
        if key in sheet:
            migrated[key] = sheet[key]
    migrated["cases"] = [
        {**case, "label": dict(old_cases[case["case_id"]]["label"])}
        for case in pack["cases"]
    ]
    return migrated


def convert_sheet(sheet: dict[str, Any]) -> dict[str, Any]:
    labels = []
    for case in sheet["cases"]:
        label = case["label"]
        if "case_id" in label:
            raise SheetError(f"Label must not contain case_id: {case['case_id']}")
        decision = label.get("decision")
        if decision not in DECISIONS:
            raise SheetError(
                f"Unknown decision for sheet case {case['case_id']}: {decision!r}"
            )
        labels.append({"case_id": case["case_id"], **label})
    result: dict[str, Any] = {"labels": labels}
    for key in ("annotation", "model"):
        if key in sheet:
            result[key] = sheet[key]
    return result


def write_output(path: Path, payload: dict[str, Any], *, allow_replace: bool) -> None:
    if path.exists() and not allow_replace:
        raise SheetError(f"Output already exists: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    migrate = commands.add_parser("migrate", help="Apply completed labels to a rebuilt blind pack")
    migrate.add_argument("--sheet", required=True, type=Path)
    migrate.add_argument("--pack", required=True, type=Path)
    migrate.add_argument("--output", required=True, type=Path)
    convert = commands.add_parser("convert", help="Convert a completed sheet to sealable labels")
    convert.add_argument("--sheet", required=True, type=Path)
    convert.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        sheet_path = args.sheet.resolve()
        output_path = args.output.resolve()
        sheet = load_sheet(sheet_path)
        if args.command == "migrate":
            pack_path = args.pack.resolve()
            if output_path == pack_path:
                raise SheetError("Migration output must not overwrite the blind pack")
            pack = load_sheet(pack_path)
            payload = migrate_sheet(sheet, pack)
            allow_replace = output_path == sheet_path
        else:
            if output_path == sheet_path:
                raise SheetError("Conversion output must not overwrite the completed sheet")
            payload = convert_sheet(sheet)
            allow_replace = False
        write_output(output_path, payload, allow_replace=allow_replace)
    except (SheetError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        print(f"annotation-sheet: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
