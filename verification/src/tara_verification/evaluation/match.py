"""Match reviewer findings to label defects (ADR 0001).

Main matching, per case, findings in output order:
1. A finding matches a defect if the category is equal and (scenario_id,
   object_id) equals the defect's location or one of its accepted_locations.
   field is reported but is not a condition. Findings and defects are paired
   one to one by a maximum matching (see pair), so a finding that could
   match two defects never takes the only defect another finding matches.
   The detected defects do not depend on the order of the findings. A paired
   finding is a true positive (tp); a finding that matches only defects
   paired with other findings is a duplicate.
2. A finding that matches no defect and whose object_id belongs to a known
   baseline defect is a known_issue. Known defects on tara_metadata also
   require the field to start with the entry's field prefix.
3. Every other finding is a false positive (fp). If (object_id, field) is a
   known non-defect, the fp carries its code (for example "null-risk").

Location-only matching repeats step 1 without the category condition and is
reported separately.

Two alternative views reuse the same steps; the main rule above is unchanged:
- field level (field_level=True): step 1 also requires the field to equal the
  field of the location or an accepted location. The ".label" and ".score" of
  one attack-potential factor count as the same field.
- differential (persistent=...): a finding whose (category, scenario_id,
  object_id, field) also occurs on the clean case of the same baseline (or in
  a separate clean-baseline run) cannot be a true positive; it is counted as
  baseline_persistent, neither tp nor fp.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..contract import Defect, Label
from .issues import BaselineIssues

OUTCOMES = ("tp", "duplicate", "known_issue", "baseline_persistent", "fp")
FACTOR_SUFFIXES = ("label", "score")


@dataclass
class FindingResult:
    index: int
    finding: dict
    outcome: str
    defect_id: str | None = None
    known_issue: str | None = None
    non_defect: str | None = None
    location_only_defect: str | None = None  # defect whose location it hits, any category


@dataclass
class CaseMatch:
    case_id: str
    case_type: str
    findings: list[FindingResult] = field(default_factory=list)
    detected: dict[str, int | None] = field(default_factory=dict)  # defect_id -> finding index
    detected_location_only: dict[str, int | None] = field(default_factory=dict)

    def count(self, outcome: str) -> int:
        return sum(1 for f in self.findings if f.outcome == outcome)

    @property
    def tp(self) -> int:
        return self.count("tp")

    @property
    def fp(self) -> int:
        return self.count("fp")

    @property
    def fn(self) -> int:
        return sum(1 for v in self.detected.values() if v is None)

    @property
    def location_only(self) -> dict[str, int]:
        hit = sum(1 for v in self.detected_location_only.values() if v is not None)
        unmatched = sum(1 for f in self.findings
                        if f.location_only_defect is None and f.outcome != "known_issue")
        return {"tp": hit, "fn": len(self.detected_location_only) - hit, "fp": unmatched}


def factor_field(field: str) -> str:
    """Field with a trailing .label or .score removed, so that the label and the
    score of one attack-potential factor compare equal."""
    head, _, last = field.rpartition(".")
    return head if head and last in FACTOR_SUFFIXES else field


def locations(defect: Defect, *, field_level: bool = False) -> set[tuple[str, ...]]:
    locs = (defect.location, *defect.accepted_locations)
    if field_level:
        return {(loc.scenario_id, loc.object_id, factor_field(loc.field)) for loc in locs}
    return {(loc.scenario_id, loc.object_id) for loc in locs}


def finding_key(f: dict) -> tuple[str, str, str, str]:
    """(category, scenario_id, object_id, field): identity of a finding across runs."""
    loc = f["location"]
    return (f["category"], loc["scenario_id"], loc["object_id"], loc["field"])


def match_case(label: Label, findings: list[dict],
               issues: BaselineIssues | None, *, field_level: bool = False,
               persistent: set[tuple[str, str, str, str]] | None = None) -> CaseMatch:
    result = CaseMatch(label.case_id, label.case_type,
                       detected={d.defect_id: None for d in label.defects},
                       detected_location_only={d.defect_id: None for d in label.defects})
    candidates: list[list[str]] = []  # per finding: matching defect IDs, in label order
    for i, f in enumerate(findings):
        loc = f["location"]
        key: tuple[str, ...] = (loc["scenario_id"], loc["object_id"])
        if field_level:
            key += (factor_field(loc["field"]),)
        r = FindingResult(i, f, "fp")
        if persistent is not None and finding_key(f) in persistent:
            r.outcome = "baseline_persistent"
            result.findings.append(r)
            candidates.append([])
            continue
        same_place = [d for d in label.defects
                      if key in locations(d, field_level=field_level)]
        for d in same_place:
            if r.location_only_defect is None:
                r.location_only_defect = d.defect_id
            if result.detected_location_only[d.defect_id] is None:
                result.detected_location_only[d.defect_id] = i
                r.location_only_defect = d.defect_id
        matches = [d.defect_id for d in same_place if d.category == f["category"]]
        candidates.append(matches)
        if matches:
            r.outcome, r.defect_id = "duplicate", matches[0]
        elif issues and (code := issues.known_defect(loc["object_id"], loc["field"])):
            r.outcome, r.known_issue = "known_issue", code
        elif issues:
            r.non_defect = issues.non_defect(loc["object_id"], loc["field"])
        result.findings.append(r)
    for defect_id, i in pair(candidates, [d.defect_id for d in label.defects]).items():
        result.detected[defect_id] = i
        result.findings[i].outcome, result.findings[i].defect_id = "tp", defect_id
    return result


def pair(candidates: list[list[str]], defect_ids: list[str]) -> dict[str, int]:
    """Maximum matching of findings to defects: defect_id -> finding index.

    candidates[i] lists the defects finding i matches. Defects are paired in
    label order, each with the earliest free finding that matches it; when
    none is free, an augmenting path (Kuhn) moves other findings to other
    defects they also match. A paired defect stays paired, so the set of
    detected defects is the first maximum set in label order and does not
    depend on the order of the findings. Only which finding of several
    counts as the TP does."""
    by_defect = {d: [i for i, c in enumerate(candidates) if d in c] for d in defect_ids}
    owner: dict[int, str] = {}  # finding index -> defect_id

    def augment(d: str, seen: set[int]) -> bool:
        for i in by_defect[d]:
            if i not in owner and i not in seen:
                seen.add(i)
                owner[i] = d
                return True
        for i in by_defect[d]:
            if i in seen:
                continue
            seen.add(i)
            if augment(owner[i], seen):
                owner[i] = d
                return True
        return False

    for d in defect_ids:
        augment(d, set())
    return {d: i for i, d in owner.items()}
