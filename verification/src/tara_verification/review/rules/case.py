"""Read the review input: one TARA plus the item definition and specification.

The split layout and the choice between case and split context are in
review/layout.py, shared with the LLM reviewer. Labels are outside the split
directory, so the reviewer never sees them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ..layout import (ITEM_FILE, SPEC_FILE, TARA_FILE, case_dir, case_id_of, case_ids,
                      context_dir)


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
    if not (split / "cases").is_dir():
        raise CaseError(f"{split} is not a split directory: it has no cases/ directory")
    contexts: dict[Path, tuple[dict, str]] = {}
    return [load_case(split, cid, contexts) for cid in case_ids(split)]


def load_case(split: Path, case_id: str,
              contexts: dict[Path, tuple[dict, str]] | None = None) -> Case:
    """One case of a split directory, with its own context or the split context.
    contexts caches contexts that are already read."""
    d = context_dir(split, case_id)
    if contexts is None or d not in contexts:
        ctx = _load_context(d)
        if contexts is not None:
            contexts[d] = ctx
    else:
        ctx = contexts[d]
    return Case(case_id, _read_json(case_dir(split, case_id) / TARA_FILE), *ctx)


def load_split_context(split: Path, tara: Path) -> Case:
    """A TARA file reviewed with the split context, for example the clean
    baseline. The case ID is the content hash of the file (layout.case_id_of)."""
    try:
        case_id = case_id_of(tara.read_bytes().decode("utf-8"))  # as the LLM reviewer
    except (OSError, UnicodeDecodeError) as exc:
        raise CaseError(f"cannot read {tara}: {exc}") from exc
    return Case(case_id, _read_json(tara), *_load_context(context_dir(split, None)))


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
