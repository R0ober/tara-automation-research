"""Run every registered check on a case.

A check is a function that takes a Case and returns an iterable of findings.
Each check reports one finding per symptom. The engine then merges the
findings that ADR 0001 evaluation cannot tell apart: the same category,
scenario_id and object_id. One defect often shows several symptoms on one
object, for example a wrong asset ID breaks the reference and the summary row
of the same scenario. Evaluation matches all of them to the same label, so
merging does not change recall or false positives. It gives one complete
finding per object and keeps finding counts free of repeated symptoms.

Symptoms on different objects stay separate findings, for example a leaf
total and the aggregate of its root. Only the label's accepted_locations
keep them from counting as false positives.

The order of CHECKS does not affect the output.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from ...contract import Finding
from . import flat_tree, rationale, references, scoring, summary
from .case import Case
from .finding import problems, sort_key

Check = Callable[[Case], Iterable[Finding]]

CHECKS: list[Check] = [*references.CHECKS, *scoring.CHECKS, *summary.CHECKS,
                       *flat_tree.CHECKS, *rationale.CHECKS]


def review(case: Case, checks: list[Check] | None = None, merge: bool = True) -> list[Finding]:
    """Findings of all checks, without duplicates, in a fixed order.

    With merge=True (the default), findings with the same category,
    scenario_id and object_id are merged into one (see merge_by_object).

    Raises ValueError if a check returns a finding that breaks the contract.
    """
    found: set[Finding] = set()
    for check in CHECKS if checks is None else checks:
        for f in check(case):
            bad = problems(f)
            if bad:
                raise ValueError(f"{check.__name__} returned an invalid finding "
                                 f"{f.location}: {'; '.join(bad)}")
            found.add(f)
    ordered = sorted(found, key=sort_key)
    return merge_by_object(ordered) if merge else ordered


def merge_by_object(findings: list[Finding]) -> list[Finding]:
    """One finding per (category, scenario_id, object_id).

    The input must be sorted by sort_key. The merged finding keeps the location
    of the first finding of its group, joins the distinct claims in order and
    keeps every distinct evidence entry in order. The field of each merged
    symptom stays visible in its claim and evidence.
    """
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        key = (f.category, f.location.scenario_id, f.location.object_id)
        groups.setdefault(key, []).append(f)
    merged = []
    for group in groups.values():
        first = group[0]
        if len(group) == 1:
            merged.append(first)
            continue
        claims = list(dict.fromkeys(f.claim for f in group))
        evidence = tuple(dict.fromkeys(e for f in group for e in f.evidence))
        merged.append(Finding(first.category, first.location, " ".join(claims), evidence))
    return sorted(merged, key=sort_key)
