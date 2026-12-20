"""Step 5: rationale checks (U1, U6).

U1: a rated impact has a justification, and a scored attack step has a
scoring_basis. A rationale that is not a string, or that is empty or a
placeholder of the ADR 0001 word list such as "TBD", counts as missing.

U6: a residual feasibility or residual risk is stated only after a measure is
verified. The TARA format has no record of verified measures, so every stated
residual value is unsupported. The claim says whether residual_risk_status
still reads "Unassessed".

A residual value of a Retain or Accept decision that repeats the inherent
value needs no measure and is not reported.

A null rating, score or residual value means "not assessed" and is never
reported. A placeholder ("", "N/A", "-", "TBD") counts as null.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from ...contract import Finding
from .case import Case
from .finding import finding, quote
from .shapes import as_dict, as_id, as_list, node_location, nodes_with_path, scenarios

DIMENSIONS = ("Safety", "Financial", "Operational", "Privacy")
IMPACT = "associated_damage_scenario.impact_ratings"
TREATMENT = "proposed_risk_treatment"
SUMMARY = "traceability_and_risk_summary"
RESIDUAL = ("target_residual_feasibility", "target_residual_risk_value",
            "target_residual_risk_level")
SUMMARY_RESIDUAL = ("residual_feasibility", "residual_risk")
RD = "risk_determination"

# The inherent value that a residual value of a Retain or Accept decision repeats.
_TREATMENT_INHERENT = {
    "target_residual_feasibility": "aggregated_attack_feasibility",
    "target_residual_risk_value": "inherent_risk_value",
    "target_residual_risk_level": "inherent_risk_level",
}
_SUMMARY_INHERENT = {"residual_feasibility": "inherent_feasibility",
                     "residual_risk": "inherent_risk"}
_NO_MEASURE = ("retain", "accept")
_PLACEHOLDERS = {"", "n/a", "na", "-", "--", "tbd", "none", "null"}
# A missing rationale: the word list of ADR 0001, kept apart from the rating
# placeholders above so that a change to one does not change the other.
_NO_RATIONALE = frozenset({"", "tbd", "n/a", "na", "-", "--", "none", "null"})
_UNASSESSED = re.compile(r"^\s*(unassessed|not\s+(yet\s+)?assessed|pending|tbd|to be)",
                         re.IGNORECASE)


def check_impact_justifications(case: Case) -> Iterator[Finding]:
    """U1: every rated impact has a justification."""
    for ts, s in scenarios(case.tara):
        ratings = as_dict(as_dict(s.get("associated_damage_scenario")).get("impact_ratings"))
        for d in DIMENSIONS:
            entry = ratings.get(d)
            if not isinstance(entry, dict) or not _assessed(entry.get("rating")):
                continue
            if _blank(entry.get("justification")):
                yield finding(
                    "unsupported", ts, ts, f"{IMPACT}.{d}.justification",
                    f"The {d} impact is rated {_show(entry['rating'])}, but the rating has "
                    "no justification.",
                    [quote("tara", ts, f"{IMPACT}.{d}.rating", entry["rating"])])


def check_scoring_basis(case: Case) -> Iterator[Finding]:
    """U1: every scored attack step has a scoring_basis."""
    for ts, s in scenarios(case.tara):
        for node, path in nodes_with_path(s.get("attack_tree")):
            ap = node.get("attack_potential")
            if not isinstance(ap, dict) or not _scored(ap):
                continue
            if _blank(node.get("scoring_basis")):
                obj, field = node_location(ts, node, path, "scoring_basis")
                evidence = _score_evidence(ts, node, path, ap)
                yield finding(
                    "unsupported", ts, obj, field,
                    "The attack step is scored, but it has no scoring_basis.", evidence)


def check_residual_risk(case: Case) -> Iterator[Finding]:
    """U6: no residual value without a verified measure."""
    status_by_ts: dict[str, object] = {}
    for ts, s in scenarios(case.tara):
        treatment = as_dict(s.get(TREATMENT))
        status = treatment.get("residual_risk_status")
        retained = _retained(treatment)
        status_by_ts.setdefault(ts, (status, retained))
        rd = as_dict(s.get(RD))
        for key in RESIDUAL:
            value = treatment.get(key)
            if not _assessed(value) or \
                    (retained and _same(value, rd.get(_TREATMENT_INHERENT[key]))):
                continue
            yield _residual(ts, f"{TREATMENT}.{key}", value, status)
    for row in map(as_dict, as_list(case.tara.get(SUMMARY))):
        ts = as_id(row.get("threat_scenario_id"))
        if ts not in status_by_ts:
            continue  # the summary row checks report rows without a scenario
        status, retained = status_by_ts[ts]
        for key in SUMMARY_RESIDUAL:
            value = row.get(key)
            if not _assessed(value) or \
                    (retained and _same(value, row.get(_SUMMARY_INHERENT[key]))):
                continue
            yield _residual(ts, f"{SUMMARY}.{key}", value, status)


CHECKS = [check_impact_justifications, check_scoring_basis, check_residual_risk]


# Helpers


def _residual(ts: str, field: str, value: object, status: object) -> Finding:
    if isinstance(status, str) and _UNASSESSED.match(status):
        why = "residual_risk_status says the residual risk is not assessed yet"
        evidence = [quote("tara", ts, field, value),
                    quote("tara", ts, f"{TREATMENT}.residual_risk_status", status)]
    else:
        why = "the TARA records no verified cybersecurity measure"
        evidence = [quote("tara", ts, field, value)]
    return finding(
        "unsupported", ts, ts, field,
        f"{field} is {_show(value)}, but {why}, so no residual value can be stated yet.",
        evidence)


def _assessed(x: object) -> bool:
    """x is a value, not null or a placeholder such as "N/A"."""
    if x is None:
        return False
    return not (isinstance(x, str) and x.strip().lower() in _PLACEHOLDERS)


def _retained(treatment: dict) -> bool:
    """The decision is Retain or Accept, which needs no measure."""
    option = treatment.get("risk_treatment_option")
    return isinstance(option, str) and option.strip().lower() in _NO_MEASURE


def _same(a: object, b: object) -> bool:
    """Equal values; strings compare without spaces ("3 / 5" equals "3/5")."""
    if isinstance(a, str) and isinstance(b, str):
        return "".join(a.split()) == "".join(b.split())
    return type(a) is type(b) and a == b


def _scored(ap: dict) -> bool:
    """The step has a total score or a factor score."""
    if _assessed(ap.get("total_score")):
        return True
    return any(isinstance(e, dict) and _assessed(e.get("score")) for e in ap.values())


def _score_evidence(ts: str, node: dict, path: str, ap: dict) -> list:
    if _assessed(ap.get("total_score")):
        return [quote("tara", *node_location(ts, node, path, "attack_potential.total_score"),
                      ap["total_score"])]
    factor, entry = next((k, e) for k, e in ap.items()
                         if isinstance(e, dict) and _assessed(e.get("score")))
    return [quote("tara", *node_location(ts, node, path, f"attack_potential.{factor}.score"),
                  entry["score"])]


def _blank(x: object) -> bool:
    """A missing rationale: not a string, or, trimmed and in lower case, a
    word of _NO_RATIONALE (empty, "tbd", ...)."""
    return not isinstance(x, str) or x.strip().lower() in _NO_RATIONALE


def _show(value: object) -> str:
    return value if isinstance(value, str) and value.strip() else json.dumps(value)
