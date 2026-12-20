"""Write cases, labels, rejected cases and the manifest of a dataset.

rejected.jsonl holds only candidates that failed validation. Skipped sites
and duplicate content are listed in the manifest.

Layout (labels stay outside the split directory that reviewers see):

    <out>/manifest.json
    <out>/rejected.jsonl
    <out>/labels/<case_id>.json
    <out>/<split>/context/item-definition.json
    <out>/<split>/context/functional-specification.txt
    <out>/<split>/cases/<case_id>/tara.json

A dataset configuration (config.py) writes every split of several systems at
once. Then every case holds its own context and there is no split context:

    <out>/<split>/cases/<case_id>/tara.json
    <out>/<split>/cases/<case_id>/item-definition.json
    <out>/<split>/cases/<case_id>/functional-specification.txt

Reviewers read either layout (review/layout.py). Git stores the identical
context files of one system once.

Every split also gets one clean case per system: the canonical baseline TARA,
unchanged, with a label of case_type "clean" and no defects (ADR 0001).
Evaluation reads its findings as the baseline findings of that system.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..contract import Base, Label, check_label, to_dict
from .load import Inputs, canonical
from .operators import Candidate

CASE_ID_LENGTH = 6


class DatasetError(Exception):
    """The dataset cannot be written safely."""


@dataclass(frozen=True)
class Rejected:
    """A site that produced no case: skipped, failed validation, or duplicate."""
    operator: str
    scenario_id: str
    object_id: str
    field: str
    stage: str  # "skip", "validate" or "duplicate"
    reasons: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"operator": self.operator, "scenario_id": self.scenario_id,
                "object_id": self.object_id, "field": self.field,
                "stage": self.stage, "reasons": list(self.reasons)}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


@dataclass(frozen=True)
class Case:
    case_id: str
    text: str  # canonical TARA
    candidate: Candidate | None  # the single defect; None for other case types
    triple: tuple | None = None  # the three defects of a triple case (triple.py)
    benign: tuple | None = None  # the edits of a benign case (benign.py)


def clean_case_id(text: str, split: str) -> str:
    """ID of a clean case. The content is the same in every split, so the ID
    also hashes the split: dev and test never share a case ID or a label file."""
    return case_id_of(f"clean:{split}\n{text}")


def clean_case(inputs: Inputs, cases: list[Case], split: str) -> Case:
    """The canonical baseline as a case. Its ID must not collide with an
    injected case."""
    text = canonical(inputs.tara)
    cid = clean_case_id(text, split)
    if any(c.case_id == cid for c in cases):
        raise DatasetError(f"case_id collision: {cid} for the clean case; "
                           f"increase CASE_ID_LENGTH")
    return Case(cid, text, None)


def case_id_of(text: str) -> str:
    return "c-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:CASE_ID_LENGTH]


def assign_case_ids(candidates: list[Candidate]) -> tuple[list[Case], list[Rejected]]:
    """Give each candidate a content-hash ID. Identical content is dropped as
    a duplicate; a different content with the same short ID is a hash
    collision and stops the run."""
    cases: dict[str, Case] = {}
    duplicates = []
    for c in candidates:
        text = canonical(c.mutant)
        cid = case_id_of(text)
        if cid in cases:
            if cases[cid].text != text:
                raise DatasetError(f"case_id collision: {cid} for different content; "
                                   f"increase CASE_ID_LENGTH")
            first = cases[cid].candidate.site
            duplicates.append(_rejected(c, "duplicate", [
                f"same content as {cid} ({first.operator} at {first.object_id}:{first.field})"]))
            continue
        cases[cid] = Case(cid, text, c)
    return list(cases.values()), duplicates


def rejected_from_skip(skip) -> Rejected:
    s = skip.site
    return Rejected(s.operator, s.scenario_id, s.object_id, s.field, "skip", (skip.reason,))


def rejected_from_validation(candidate: Candidate, reasons: list[str]) -> Rejected:
    return _rejected(candidate, "validate", reasons)


def _rejected(c: Candidate, stage: str, reasons: list[str]) -> Rejected:
    s = c.site
    return Rejected(s.operator, s.scenario_id, s.object_id, s.field, stage, tuple(reasons))


def build_label(case: Case, inputs: Inputs, split: str, seed: int) -> Label:
    clean = case.candidate is None and case.triple is None and case.benign is None
    if case.triple is not None:
        case_type, defects = "triple", case.triple
    elif case.benign is not None:
        case_type, defects = "benign", ()
    elif clean:
        case_type, defects = "clean", ()
    else:
        case_type, defects = "single", (case.candidate.defect,)
    label = Label(
        case_id=case.case_id,
        base=Base(system=inputs.system, tag=inputs.tag or inputs.rev or "working-tree",
                  tara_sha256=inputs.tara_sha256, item_sha256=inputs.item_sha256),
        split=split, case_type=case_type, seed=seed, defects=defects,
    )
    problems = check_label(label)
    if problems:
        raise DatasetError(f"{case.case_id}: invalid label: {problems}")
    return label


@dataclass(frozen=True)
class Part:
    """The cases of one system in one split of a dataset configuration."""
    inputs: Inputs
    split: str
    seed: int
    cases: list[Case]
    rejected: list[Rejected]


def check_out(out: Path, overwrite: bool) -> None:
    """Refuse an output directory the writer may not replace: a non-empty one
    without overwrite=True, or one without a manifest.json, so the writer
    never deletes a directory it did not create."""
    if out.exists() and not out.is_dir():
        raise DatasetError(f"{out} exists and is not a directory")
    if out.exists() and any(out.iterdir()):
        if not overwrite:
            raise DatasetError(f"{out} is not empty; pass --overwrite to replace it")
        if not (out / "manifest.json").is_file():
            raise DatasetError(f"{out} has no manifest.json; refusing to delete it")


def prepare_out(out: Path, overwrite: bool) -> None:
    """Create an empty output directory, replacing an old dataset (check_out)."""
    check_out(out, overwrite)
    if out.exists() and any(out.iterdir()):
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)


def write_atomically(out: Path, overwrite: bool, write: Callable[[Path], None]) -> None:
    """Run write(tmp) on a new directory beside out, then put it in place of
    out. If write fails, out is unchanged: an old dataset is never lost to a
    half-written one."""
    check_out(out, overwrite)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(dir=out.parent, prefix=f".{out.name}.new-"))
    try:
        write(tmp)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    if out.exists():
        old = Path(tempfile.mkdtemp(dir=out.parent, prefix=f".{out.name}.old-"))
        old.rmdir()
        out.rename(old)
        tmp.rename(out)
        shutil.rmtree(old)
    else:
        tmp.rename(out)


def write_dataset(out: Path, *, inputs: Inputs, split: str, seed: int, cases: list[Case],
                  rejected: list[Rejected], manifest: dict) -> None:
    """Write a dataset into an empty directory (prepare_out or write_atomically)."""
    context = out / split / "context"
    context.mkdir(parents=True)
    (context / "item-definition.json").write_bytes(inputs.item_bytes)
    (context / "functional-specification.txt").write_bytes(inputs.spec_bytes)
    labels = out / "labels"
    labels.mkdir()
    for case in sorted(cases, key=lambda c: c.case_id):
        case_dir = out / split / "cases" / case.case_id
        case_dir.mkdir(parents=True)
        (case_dir / "tara.json").write_text(case.text, "utf-8")
        label = build_label(case, inputs, split, seed)
        (labels / f"{case.case_id}.json").write_text(
            json.dumps(to_dict(label), indent=2, ensure_ascii=False) + "\n", "utf-8")
    if any(r.stage != "validate" for r in rejected):
        raise DatasetError("rejected.jsonl holds only validation failures")
    (out / "rejected.jsonl").write_text("".join(r.to_json() + "\n" for r in rejected), "utf-8")
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", "utf-8")


def write_parts(out: Path, parts: list[Part], manifest: dict) -> None:
    """Write a prepared multi-system dataset: every case with its own context,
    labels of all splits in labels/, rejected cases tagged with split and
    system. out must be an empty directory (prepare_out or write_atomically).
    A case ID may occur once in the whole dataset: check_case_ids() first."""
    check_case_ids(parts)
    labels = out / "labels"
    labels.mkdir()
    rows = []
    for part in parts:
        for case in sorted(part.cases, key=lambda c: c.case_id):
            case_dir = out / part.split / "cases" / case.case_id
            case_dir.mkdir(parents=True)
            (case_dir / "tara.json").write_text(case.text, "utf-8")
            (case_dir / "item-definition.json").write_bytes(part.inputs.item_bytes)
            (case_dir / "functional-specification.txt").write_bytes(part.inputs.spec_bytes)
            label = build_label(case, part.inputs, part.split, part.seed)
            (labels / f"{case.case_id}.json").write_text(
                json.dumps(to_dict(label), indent=2, ensure_ascii=False) + "\n", "utf-8")
        for r in part.rejected:
            if r.stage != "validate":
                raise DatasetError("rejected.jsonl holds only validation failures")
            rows.append(json.dumps({"split": part.split, "system": part.inputs.system,
                                    **r.to_dict()}, ensure_ascii=False))
    (out / "rejected.jsonl").write_text("".join(row + "\n" for row in rows), "utf-8")
    manifest["files"] = file_hashes(out)
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", "utf-8")


def file_hashes(dataset: Path) -> dict[str, str]:
    """SHA-256 of every file of a dataset but the manifest, by relative path
    (ADR 0002: the manifest of a frozen dataset records every case and label)."""
    return {p.relative_to(dataset).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(Path(dataset).rglob("*"))
            if p.is_file() and p.relative_to(dataset).as_posix() != "manifest.json"}


def check_file_hashes(dataset: Path) -> list[str]:
    """Differences between a dataset's files and the hashes its manifest
    records; empty if they match."""
    try:
        recorded = json.loads((Path(dataset) / "manifest.json").read_text("utf-8"))["files"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [f"the manifest records no file hashes: {exc!r}"]
    found = file_hashes(dataset)
    problems = [f"{p}: missing" for p in sorted(set(recorded) - set(found))]
    problems += [f"{p}: not in the manifest" for p in sorted(set(found) - set(recorded))]
    problems += [f"{p}: changed" for p in sorted(set(found) & set(recorded))
                 if found[p] != recorded[p]]
    return problems


def check_case_ids(parts: list[Part]) -> None:
    """A case ID may occur once in the whole dataset."""
    owner: dict[str, tuple[str, str]] = {}
    for part in parts:
        for case in part.cases:
            where = (part.split, part.inputs.system)
            if case.case_id in owner:
                raise DatasetError(f"case_id collision: {case.case_id} in {owner[case.case_id]} "
                                   f"and {where}; increase CASE_ID_LENGTH")
            owner[case.case_id] = where
