"""Match reviewer findings to label defects (ADR 0001).

Main matching, per case, findings in output order:
1. A finding matches a defect if the category is equal and (scenario_id,
   object_id) equals the defect's location or one of its accepted_locations.
   field is reported but is not a condition. The first match of a defect is a
   true positive (tp); later matches of the same defect are duplicates.
2. A finding that matches no defect and whose object_id belongs to a known
   baseline defect is a known_issue. Known defects on tara_metadata also
   require the field to start with the entry's field prefix.
3. Every other finding is a false positive (fp). If (object_id, field) is a
   known non-defect, the fp carries its code (for example "null-risk").

Location-only matching repeats step 1 without the category condition and is
reported separately.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..contract import Defect, Label
from .issues import BaselineIssues

OUTCOMES = ("tp", "duplicate", "known_issue", "fp")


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


def locations(defect: Defect) -> set[tuple[str, str]]:
    return {(loc.scenario_id, loc.object_id)
            for loc in (defect.location, *defect.accepted_locations)}


def match_case(label: Label, findings: list[dict],
               issues: BaselineIssues | None) -> CaseMatch:
    result = CaseMatch(label.case_id, label.case_type,
                       detected={d.defect_id: None for d in label.defects},
                       detected_location_only={d.defect_id: None for d in label.defects})
    for i, f in enumerate(findings):
        loc = f["location"]
        key = (loc["scenario_id"], loc["object_id"])
        r = FindingResult(i, f, "fp")
        same_place = [d for d in label.defects if key in locations(d)]
        for d in same_place:
            if r.location_only_defect is None:
                r.location_only_defect = d.defect_id
            if result.detected_location_only[d.defect_id] is None:
                result.detected_location_only[d.defect_id] = i
                r.location_only_defect = d.defect_id
        matches = [d for d in same_place if d.category == f["category"]]
        fresh = [d for d in matches if result.detected[d.defect_id] is None]
        if fresh:
            r.outcome, r.defect_id = "tp", fresh[0].defect_id
            result.detected[fresh[0].defect_id] = i
        elif matches:
            r.outcome, r.defect_id = "duplicate", matches[0].defect_id
        elif issues and (code := issues.known_defect(loc["object_id"], loc["field"])):
            r.outcome, r.known_issue = "known_issue", code
        elif issues:
            r.non_defect = issues.non_defect(loc["object_id"], loc["field"])
        result.findings.append(r)
    return result
