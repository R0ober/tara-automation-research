"""The blind bundle: the in-scope cases in the split layout, nothing else.

    <bundle>/cases/<case_id>/tara.json
    <bundle>/cases/<case_id>/item-definition.json
    <bundle>/cases/<case_id>/functional-specification.txt

Every case carries its own context, so cases of both systems and both
splits sit side by side and the directory name tells nothing. Labels, the
manifest, rejected.jsonl, patch files and the split names stay out. The
bundle is checked after it is written and removed if the check fails.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from ..review.layout import ITEM_FILE, SPEC_FILE, TARA_FILE, case_dir, context_dir
from .targets import CrosscheckError, Target

FORBIDDEN_DIRS = {"labels"}
FORBIDDEN_FILES = {"manifest.json", "rejected.jsonl"}
CASE_FILES = (TARA_FILE, ITEM_FILE, SPEC_FILE)


def source_files(dataset: Path, target: Target) -> dict[str, Path]:
    """The three files of a case in the dataset, by bundle file name."""
    split = Path(dataset) / target.split
    ctx = context_dir(split, target.case_id)
    return {TARA_FILE: case_dir(split, target.case_id) / TARA_FILE,
            ITEM_FILE: ctx / ITEM_FILE, SPEC_FILE: ctx / SPEC_FILE}


def problems(root: Path, targets: list[Target]) -> list[str]:
    """Everything in a bundle that could expose a label or the split."""
    found = []
    expected = {f"cases/{t.case_id}/{name}" for t in targets for name in CASE_FILES}
    splits = {t.split for t in targets}
    for path in sorted(Path(root).rglob("*")):
        rel = path.relative_to(root)
        if any(part.lower() in FORBIDDEN_DIRS | splits for part in rel.parts):
            found.append(f"{rel}: path names a labels directory or a split")
        if not path.is_file():
            continue
        if path.name.lower() in FORBIDDEN_FILES:
            found.append(f"{rel}: forbidden file {path.name}")
        elif rel.as_posix() not in expected:
            found.append(f"{rel}: not a case file")
        if path.suffix == ".json":
            try:
                data = json.loads(path.read_text("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                found.append(f"{rel}: not valid JSON")
                continue
            if isinstance(data, dict) and {"defects", "patch_id"} & set(data):
                found.append(f"{rel}: looks like a label or a patch")
    missing = sorted(expected - {p.relative_to(root).as_posix()
                                 for p in Path(root).rglob("*") if p.is_file()})
    found += [f"{m}: missing" for m in missing]
    return found


def export(dataset: Path, targets: list[Target], out: Path) -> None:
    """Write the bundle into out, which must not exist or be empty."""
    out = Path(out)
    if not targets:
        raise CrosscheckError("no case is in the cross-check scope")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise CrosscheckError(f"{out} exists and is not empty")
    for t in targets:
        d = case_dir(out, t.case_id)
        d.mkdir(parents=True)
        for name, src in source_files(dataset, t).items():
            try:
                shutil.copyfile(src, d / name)
            except OSError as exc:
                shutil.rmtree(out)
                raise CrosscheckError(f"cannot copy {src}: {exc}") from exc
    found = problems(out, targets)
    if found:
        shutil.rmtree(out)
        raise CrosscheckError("bundle removed: " + "; ".join(found))
