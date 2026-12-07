"""Minimal self-check of a reviewer on a labelled split.

This is not the evaluation of the project. It lets a reviewer author measure
recall and false positives on dev while developing. It reads the labels, so
it lives outside review/, and no reviewer imports it. Remove this module
once tara_verification.evaluation is merged, which does the same and more.

Matching follows ADR 0001: a finding matches a defect when the category,
scenario_id and object_id agree with the defect location or one of its
accepted_locations. The field is not a match condition. A finding on a known
baseline violation (manifest.json, known_violations) is not a false
positive.

Command line:
    python -m tara_verification.selfcheck --dataset DIR --split dev --run RUN_DIR
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .contract import Defect, Finding, Label


@dataclass
class OperatorScore:
    """Counts for one operator. A clean case counts under "clean"."""
    cases: int = 0
    detected: int = 0
    false_positives: int = 0
    missed: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float | None:
        return self.detected / self.cases if self.cases else None


def matches(f: Finding, d: Defect) -> bool:
    """The ADR 0001 match: category, scenario_id and object_id."""
    if f.category != d.category:
        return False
    where = (f.location.scenario_id, f.location.object_id)
    return any(where == (loc.scenario_id, loc.object_id)
               for loc in (d.location, *d.accepted_locations))


def is_known(f: Finding, known: set[tuple[str, str, str]], system: str) -> bool:
    return (system, f.location.object_id, f.location.field) in known


def score(labels: Iterable[Label], findings: dict[str, list[Finding]],
          known: set[tuple[str, str, str]]) -> dict[str, OperatorScore]:
    """Recall and false positives per operator.

    A defect is detected when at least one finding matches it. A finding is a
    false positive when it matches no defect of its case and is not a known
    violation. A case with several defects counts once per defect, and its
    false positives count under each of its operators.
    """
    out: dict[str, OperatorScore] = {}
    for label in labels:
        found = findings.get(label.case_id, [])
        fp = sum(1 for f in found
                 if not is_known(f, known, label.base.system) and not any(matches(f, d) for d in label.defects))
        operators = [d.operator for d in label.defects] or ["clean"]
        for d in label.defects:
            s = out.setdefault(d.operator, OperatorScore())
            s.cases += 1
            if any(matches(f, d) for f in found):
                s.detected += 1
            else:
                s.missed.append(label.case_id)
        if not label.defects:
            out.setdefault("clean", OperatorScore()).cases += 1
        for op in dict.fromkeys(operators):
            out[op].false_positives += fp
    return dict(sorted(out.items()))


def load_labels(dataset: Path, split: str) -> list[Label]:
    """The labels of one split, read from DATASET/labels."""
    labels = []
    for path in sorted((dataset / "labels").glob("*.json")):
        label = Label.from_dict(json.loads(path.read_text("utf-8")))
        if label.split == split:
            labels.append(label)
    return labels


def load_findings(run_dir: Path) -> dict[str, list[Finding]]:
    """cases/<case_id>/findings.json of a run directory."""
    return {path.parent.name: [Finding.from_dict(f) for f in
                               json.loads(path.read_text("utf-8"))["findings"]]
            for path in sorted(run_dir.glob("cases/*/findings.json"))}


def load_known(dataset: Path) -> set[tuple[str, str, str]]:
    """(system, object_id, field) of each known violation in manifest.json: the
    top-level list of a one-system dataset, or the lists of every system of a
    dataset configuration (manifest inputs.<system>)."""
    manifest = json.loads((dataset / "manifest.json").read_text("utf-8"))
    if "config" in manifest:
        lists = {s: r.get("known_violations") for s, r in manifest["inputs"].items()}
    elif "known_violations" in manifest:
        lists = {manifest.get("inputs", {}).get("system", "?"): manifest["known_violations"]}
    else:  # written before known violations were recorded
        lists = {}
    out: set[tuple[str, str, str]] = set()
    for system, known in lists.items():
        if known is None:
            print(f"warning: the {system} inputs match no pinned baseline, so no baseline "
                  "violation is known; every finding on one counts as a false positive",
                  file=sys.stderr)
        out |= {(system, v[1], v[2]) for v in known or []}
    return out


def format_table(scores: dict[str, OperatorScore]) -> str:
    rows = [("operator", "cases", "detected", "recall", "false positives")]
    for op, s in scores.items():
        recall = "-" if op == "clean" else _pct(s.recall)  # a clean case has no defect
        rows.append((op, str(s.cases), str(s.detected), recall,
                     str(s.false_positives)))
    width = [max(len(r[i]) for r in rows) for i in range(5)]
    lines = ["  ".join(c.ljust(w) for c, w in zip(r, width)).rstrip() for r in rows]
    missed = [c for s in scores.values() for c in s.missed]
    if missed:
        lines.append("missed: " + ", ".join(missed))
    return "\n".join(lines) + "\n"


def _pct(x: float | None) -> str:
    return "-" if x is None else f"{100 * x:.0f}%"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.selfcheck",
        description="Score reviewer findings against the labels of one split "
                    "(ADR 0001 matching).")
    p.add_argument("--dataset", type=Path, required=True,
                   help="dataset directory with manifest.json and labels/")
    p.add_argument("--split", default="dev", help="split to score (default: dev)")
    p.add_argument("--run", type=Path, required=True,
                   help="reviewer run directory with cases/<case_id>/findings.json")
    args = p.parse_args(argv)
    try:
        labels = load_labels(args.dataset, args.split)
        findings = load_findings(args.run)
        known = load_known(args.dataset)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not labels:
        print(f"error: no labels for split {args.split} in {args.dataset}", file=sys.stderr)
        return 2
    missing = sorted({lb.case_id for lb in labels} - set(findings))
    if missing:
        print(f"error: no findings.json for {len(missing)} cases, e.g. {missing[0]}",
              file=sys.stderr)
        return 2
    sys.stdout.write(format_table(score(labels, findings, known)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
