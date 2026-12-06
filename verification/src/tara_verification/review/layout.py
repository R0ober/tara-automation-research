"""Where a reviewer finds its input in a split directory (ADR 0001).

A split directory has this layout:

    <split>/context/item-definition.json             split context (optional)
    <split>/context/functional-specification.txt
    <split>/cases/<case_id>/tara.json
    <split>/cases/<case_id>/item-definition.json     case context (optional)
    <split>/cases/<case_id>/functional-specification.txt

A case that holds its own item definition uses its own context, so one split
can mix cases of several systems. Every other case uses the split context.
Both reviewers resolve the context with context_dir(), so they always read
the same files. Labels are outside the split directory.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

CASES_DIR = "cases"
CONTEXT_DIR = "context"
TARA_FILE = "tara.json"
ITEM_FILE = "item-definition.json"
SPEC_FILE = "functional-specification.txt"


def case_dir(split: Path, case_id: str) -> Path:
    return Path(split) / CASES_DIR / case_id


def context_dir(split: Path, case_id: str | None) -> Path:
    """The directory with the item definition and specification of a case.

    The case directory if it holds either context file, else the split
    context. A case directory with only one of the two files is an error at
    read time, not a silent fallback.
    """
    if case_id is not None:
        own = case_dir(split, case_id)
        if (own / ITEM_FILE).exists() or (own / SPEC_FILE).exists():
            return own
    return Path(split) / CONTEXT_DIR


def case_ids(split: Path) -> list[str]:
    """Case IDs of a split, sorted. Empty if the split has no cases/."""
    root = Path(split) / CASES_DIR
    if not root.is_dir():
        return []
    return sorted(d.name for d in root.iterdir() if d.is_dir())


def case_id_of(text: str) -> str:
    """Content-hash case ID; the same convention as the dataset writer.
    Used for a TARA reviewed outside a split, for example the clean baseline."""
    return "c-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:6]
