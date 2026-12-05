"""Read the review input: one TARA plus the item definition and specification.

A split directory, as the injector writes it, has this layout:

    <split>/context/item-definition.json
    <split>/context/functional-specification.txt
    <split>/cases/<case_id>/tara.json

Labels are outside the split directory, so the reviewer never sees them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

ITEM_FILE = "item-definition.json"
SPEC_FILE = "functional-specification.txt"
TARA_FILE = "tara.json"


class CaseError(Exception):
    """A review input is missing, unreadable or not valid JSON."""


@dataclass(frozen=True)
class Case:
    case_id: str
    tara: dict
    item: dict
    spec_text: str


def load_split(split: Path) -> list[Case]:
    """All cases of a split directory, sorted by case ID."""
    cases_dir = split / "cases"
    if not cases_dir.is_dir():
        raise CaseError(f"{split} is not a split directory: it has no cases/ directory")
    item, spec_text = _load_context(split / "context")
    return [Case(d.name, _read_json(d / TARA_FILE), item, spec_text)
            for d in sorted(cases_dir.iterdir()) if d.is_dir()]


def load_case(split: Path, case_id: str) -> Case:
    """One case of a split directory."""
    item, spec_text = _load_context(split / "context")
    return Case(case_id, _read_json(split / "cases" / case_id / TARA_FILE), item, spec_text)


def load_files(tara: Path, item: Path, spec: Path | None = None) -> Case:
    """A case from separate files, for example the reference TARA itself.

    The case ID is the TARA file name without its suffix.
    """
    spec_text = _read_text(spec) if spec is not None else ""
    return Case(tara.stem, _read_json(tara), _read_json(item), spec_text)


def _load_context(context: Path) -> tuple[dict, str]:
    return _read_json(context / ITEM_FILE), _read_text(context / SPEC_FILE)


def _read_text(path: Path) -> str:
    try:
        return path.read_text("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CaseError(f"cannot read {path}: {exc}") from exc


def _read_json(path: Path) -> dict:
    try:
        doc = json.loads(_read_text(path))
    except json.JSONDecodeError as exc:
        raise CaseError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise CaseError(f"{path} does not hold a JSON object")
    return doc
