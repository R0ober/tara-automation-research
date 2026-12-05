"""Every evidence entry of the rule-based reviewer can be checked in its document.

A "quote" entry must occur in the cited field (a string contains it, or a
non-string value has it as its JSON encoding). An "absent" entry names an ID
that the document does not define. These tests resolve each entry the way an
evidence checker would, using ADR 0001 locations.
"""

import copy
import json

import pytest

from tara_verification.review.rules import review
from tara_verification.review.rules.case import Case

SUMMARY = "traceability_and_risk_summary"
TARA_ID_KEYS = ("threat_scenario_id", "node_id", "requirement_id", "goal_id")


def _objects(doc, keys=None):
    """(id, object) for every object in doc with an ID key."""
    if isinstance(doc, dict):
        for k, v in doc.items():
            if isinstance(v, str) and k.endswith("_id") and (keys is None or k in keys):
                yield v, doc
        for v in doc.values():
            yield from _objects(v, keys)
    elif isinstance(doc, list):
        for v in doc:
            yield from _objects(v, keys)


def _walk(values, parts):
    for part in parts:
        nxt = []
        for v in values:
            for x in (v if isinstance(v, list) else [v]):
                if isinstance(x, dict) and part in x:
                    nxt.append(x[part])
        values = nxt
    return [x for v in values for x in (v if isinstance(v, list) else [v])] + \
        [v for v in values if isinstance(v, list)]


def _resolve(case, e):
    if e.document == "tara":
        tara = case.tara
        if e.object_id == "tara_metadata":
            return _walk([tara["tara_metadata"]], e.field.split("."))
        if e.field.startswith(SUMMARY + "."):
            rows = [r for r in tara[SUMMARY] if r.get("threat_scenario_id") == e.object_id]
            return _walk(rows, e.field.split(".")[1:])
        roots = [o for i, o in _objects(tara, TARA_ID_KEYS) if i == e.object_id]
        return _walk(roots, e.field.split("."))
    roots = [o for i, o in _objects(case.item) if i == e.object_id]
    return _walk(roots, e.field.split("."))


def _occurs(quote, values):
    for v in values:
        if isinstance(v, str) and quote in v:
            return True
        if not isinstance(v, str) and json.dumps(v, ensure_ascii=False) == quote:
            return True
    return False


def _defined_ids(doc):
    return {i for i, _ in _objects(doc)}


def _check(case):
    for f in review(case):
        assert f.evidence, f
        for e in f.evidence:
            if e.relation == "absent":
                doc = case.item if e.document == "item_definition" else case.tara
                assert e.quote not in _defined_ids(doc), (f.location, e)
            else:
                assert _occurs(e.quote, _resolve(case, e)), (f.location, e)


def _scenario(t, ts):
    return next(s for s in t["threat_scenarios_and_attack_trees"]
                if s["threat_scenario_id"] == ts)


def _leaf(t):
    return _scenario(t, "TS-BRK-01")["attack_tree"]["children"][0]


EDITS = {
    "factor score": lambda t: _leaf(t)["attack_potential"]["elapsed_time"].update(score=4),
    "total": lambda t: _leaf(t)["attack_potential"].update(total_score=18),
    "node band": lambda t: _leaf(t)["attack_potential"].update(feasibility_rating="Medium"),
    "root band": lambda t: _scenario(t, "TS-BRK-01")["attack_tree"].update(
        aggregated_attack_feasibility="Medium"),
    "aggregate": lambda t: _scenario(t, "TS-BRK-03")["attack_tree"].update(
        aggregated_attack_potential_score=12),
    "risk copy": lambda t: _scenario(t, "TS-BRK-01")["risk_determination"].update(
        aggregated_attack_feasibility="High"),
    "risk value": lambda t: _scenario(t, "TS-BRK-01")["risk_determination"].update(
        inherent_risk_value=5, inherent_risk_level="5 / 5"),
    "overall impact": lambda t: _scenario(t, "TS-BRK-01")["associated_damage_scenario"][
        "impact_ratings"].update(overall_impact_rating="Major"),
    "impact null": lambda t: (
        _scenario(t, "TS-BRK-01")["associated_damage_scenario"]["impact_ratings"]["Safety"]
        .update(rating=None),
        _scenario(t, "TS-BRK-01")["associated_damage_scenario"]["impact_ratings"]
        .update(overall_impact_rating="Moderate")),
    "C6": lambda t: _scenario(t, "TS-BRK-01")["associated_damage_scenario"]["impact_ratings"][
        "Financial"].update(rating="Severe"),
    "undefined ID": lambda t: _leaf(t).update(target_component="COMP-NOPE"),
    "wrong kind": lambda t: _leaf(t).update(target_interface="CONN-BRK-02"),
    "I1": lambda t: _leaf(t).update(target_interface="INT-CAN-CHASSIS",
                                    target_component="COMP-EBCM"),
    "asset": lambda t: _scenario(t, "TS-BRK-01")["targeted_asset"].update(
        asset_id="ASSET-BRK-02"),
    "summary": lambda t: t[SUMMARY][0].update(inherent_feasibility="Medium",
                                              treatment_decision="Accept (CG-BRK-02)"),
    "critical path": lambda t: _scenario(t, "TS-BRK-03")["attack_tree"].update(
        critical_attack_path=["AT-BRK-03-ROOT", "AT-BRK-03-B1"]),
    "U1": lambda t: (_leaf(t).pop("scoring_basis"),
                     _scenario(t, "TS-BRK-01")["associated_damage_scenario"]["impact_ratings"][
                         "Safety"].pop("justification")),
    "U6": lambda t: (_scenario(t, "TS-BRK-01")["proposed_risk_treatment"].update(
        target_residual_risk_value=3), t[SUMMARY][0].update(residual_risk="3 / 5")),
}


@pytest.mark.parametrize("name", sorted(EDITS))
def test_evidence_occurs_in_the_cited_field(bbw, name):
    tara = copy.deepcopy(bbw.tara)
    EDITS[name](tara)
    case = Case("test", tara, bbw.item, bbw.spec_text)
    assert review(case)
    _check(case)


def test_baseline_evidence(baseline):
    for inputs in baseline.values():
        _check(Case("baseline", inputs.tara, inputs.item, inputs.spec_text))


def test_scoring_findings_cite_their_basis(bbw):
    """A score finding cites the values its claim rests on, not only the stated value."""
    tara = copy.deepcopy(bbw.tara)
    EDITS["node band"](tara)
    (f,) = [f for f in review(Case("test", tara, bbw.item, bbw.spec_text))
            if f.location.object_id == "AT-BRK-01-B3"]
    assert [(e.object_id, e.field, e.quote) for e in f.evidence] == [
        ("AT-BRK-01-B3", "attack_potential.feasibility_rating", "Medium"),
        ("AT-BRK-01-B3", "attack_potential.total_score", "15"),
        ("tara_metadata", "methodology.feasibility_mapping.14-19", "Low"),
    ]
