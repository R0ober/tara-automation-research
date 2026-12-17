"""Step 5 of the rule-based reviewer: rationale checks (U1, U6).

Each test copies the baseline, edits values by hand, and checks the findings
that the edit adds. No test calls an injector operator.
"""

import copy

import pytest

from tara_verification.review.rules import rationale
from tara_verification.review.rules import review as review_merged
from tara_verification.review.rules.case import Case


def review(case, checks=None):
    """Findings per symptom, before the engine merges them per object."""
    return review_merged(case, checks, merge=False)

TS = "TS-BRK-01"
LEAF = "AT-BRK-01-B3"
IMPACT = "associated_damage_scenario.impact_ratings"
TREATMENT = "proposed_risk_treatment"
SUMMARY = "traceability_and_risk_summary"


def _keys(findings):
    return {(f.category, f.location.scenario_id, f.location.object_id, f.location.field)
            for f in findings}


def _run(inputs, edit, checks=rationale.CHECKS):
    tara = copy.deepcopy(inputs.tara)
    if edit:
        edit(tara)
    return review(Case("test", tara, inputs.item, inputs.spec_text), checks=checks)


def _new(inputs, edit, checks=rationale.CHECKS):
    """Findings on the edited TARA that the baseline does not have."""
    return _keys(_run(inputs, edit, checks)) - _keys(_run(inputs, None, checks))


def _u(obj, field, ts=TS):
    return ("unsupported", ts, obj, field)


def _scenario(tara, ts=TS):
    return next(s for s in tara["threat_scenarios_and_attack_trees"]
                if s["threat_scenario_id"] == ts)


def _ratings(tara, ts=TS):
    return _scenario(tara, ts)["associated_damage_scenario"]["impact_ratings"]


def _leaf(tara):
    return _scenario(tara)["attack_tree"]["children"][0]


def _row(tara, ts=TS):
    return next(r for r in tara[SUMMARY] if r["threat_scenario_id"] == ts)


def test_baselines_have_no_rationale_findings(baseline):
    for inputs in baseline.values():
        assert _run(inputs, None) == []


# U1: impact justification


@pytest.mark.parametrize("dimension", ["Safety", "Financial", "Operational", "Privacy"])
@pytest.mark.parametrize("change", ["delete", "", "   ", None, "TBD", " n/a ", "NA", "-", "--",
                                    "None", "null"])
def test_missing_justification(bbw, dimension, change):
    def edit(t):
        entry = _ratings(t)[dimension]
        if change == "delete":
            del entry["justification"]
        else:
            entry["justification"] = change
    assert _new(bbw, edit) == {_u(TS, f"{IMPACT}.{dimension}.justification")}


def test_both_rationale_lists_follow_adr_0001():
    """The reviewer and the validator keep separate copies of one word list."""
    from tara_verification.injection import validate
    adr = {"", "tbd", "n/a", "na", "-", "--", "none", "null"}
    assert rationale._NO_RATIONALE == validate._NO_RATIONALE == adr


@pytest.mark.parametrize("text", ["To be determined later.", "None of the above.", "n/a."])
def test_text_beyond_the_word_list_is_a_justification(bbw, text):
    """Only the exact words of ADR 0001 count; longer text is a known limit."""
    def edit(t):
        _ratings(t)["Safety"]["justification"] = text
    assert _new(bbw, edit) == set()


def test_unrated_impact_needs_no_justification(bbw):
    def edit(t):
        _ratings(t)["Privacy"].update(rating=None, justification=None)
    assert _new(bbw, edit) == set()


def test_justification_evidence_quotes_the_rating(bbw):
    def edit(t):
        del _ratings(t)["Safety"]["justification"]
    (f,) = _run(bbw, edit)
    assert [(e.field, e.quote) for e in f.evidence] == [(f"{IMPACT}.Safety.rating", "Severe")]


# U1: scoring basis


@pytest.mark.parametrize("change", ["delete", "", None, "TBD", "N/A"])
def test_missing_scoring_basis(bbw, change):
    def edit(t):
        if change == "delete":
            del _leaf(t)["scoring_basis"]
        else:
            _leaf(t)["scoring_basis"] = change
    assert _new(bbw, edit) == {_u(LEAF, "scoring_basis")}


def test_unscored_step_needs_no_scoring_basis(bbw):
    """AT-BRK-04-B1 has attack_potential null and no scoring_basis in the baseline."""
    def edit(t):
        node = _scenario(t, "TS-BRK-04")["attack_tree"]["children"][0]
        node["attack_potential"] = {"elapsed_time": {"label": None, "score": None},
                                    "total_score": None, "feasibility_rating": None}
    assert _new(bbw, edit) == set()


def test_step_scored_only_by_a_factor_needs_a_scoring_basis(bbw):
    def edit(t):
        node = _scenario(t, "TS-BRK-04")["attack_tree"]["children"][0]
        node["attack_potential"] = {"elapsed_time": {"label": "<=1w", "score": 1},
                                    "total_score": None}
    assert _new(bbw, edit) == {_u("AT-BRK-04-B1", "scoring_basis", "TS-BRK-04")}


def test_step_without_id_is_located_by_its_path(bbw):
    def edit(t):
        del _leaf(t)["node_id"]
        del _leaf(t)["scoring_basis"]
    assert _new(bbw, edit) == {_u(TS, "attack_tree.children.scoring_basis")}


# U6: residual risk


@pytest.mark.parametrize("key, value", [
    ("target_residual_feasibility", "Very Low"),
    ("target_residual_risk_value", 3),
    ("target_residual_risk_level", "3 / 5"),
])
def test_residual_value_while_unassessed(bbw, key, value):
    def edit(t):
        _scenario(t)[TREATMENT][key] = value
    found = _run(bbw, edit)
    assert _keys(found) == {_u(TS, f"{TREATMENT}.{key}")}
    assert "not assessed yet" in found[0].claim
    assert found[0].evidence[1].field == f"{TREATMENT}.residual_risk_status"


def test_residual_value_without_a_verified_measure(bbw):
    def edit(t):
        treatment = _scenario(t)[TREATMENT]
        treatment["target_residual_risk_value"] = 3
        treatment["residual_risk_status"] = "Acceptable after treatment."
    (f,) = _run(bbw, edit)
    assert _keys([f]) == {_u(TS, f"{TREATMENT}.target_residual_risk_value")}
    assert "no verified" in f.claim


@pytest.mark.parametrize("key, value", [("residual_feasibility", "Very Low"),
                                        ("residual_risk", "3 / 5")])
def test_residual_value_in_the_summary(bbw, key, value):
    def edit(t):
        _row(t)[key] = value
    assert _new(bbw, edit) == {_u(TS, f"{SUMMARY}.{key}")}


def test_historical_u6_on_every_scenario(bbw):
    """The old TARA filled residual risk 3 in all four scenarios with nothing verified."""
    def edit(t):
        for s in t["threat_scenarios_and_attack_trees"]:
            s[TREATMENT].update(target_residual_risk_value=3,
                                target_residual_risk_level="3 / 5")
        for r in t[SUMMARY]:
            r["residual_risk"] = "3 / 5"
    found = _new(bbw, edit, checks=None)
    expected = {_u(ts, field, ts)
                for ts in ("TS-BRK-01", "TS-BRK-02", "TS-BRK-03", "TS-BRK-04")
                for field in (f"{TREATMENT}.target_residual_risk_value",
                              f"{TREATMENT}.target_residual_risk_level",
                              f"{SUMMARY}.residual_risk")}
    assert found == expected


# Unusual shapes


@pytest.mark.parametrize("edit", [
    lambda t: _ratings(t).update(Safety="Severe"),
    lambda t: _scenario(t)["associated_damage_scenario"].update(impact_ratings=[]),
    lambda t: _leaf(t).update(attack_potential=[1, 2]),
    lambda t: _scenario(t).update(proposed_risk_treatment="Reduce"),
    lambda t: t[SUMMARY].append("row"),
    lambda t: t[SUMMARY].append({"threat_scenario_id": ["TS-BRK-01"], "residual_risk": 3}),
])
def test_unusual_shapes_do_not_crash(bbw, edit):
    _run(bbw, edit)


# Review fixes: placeholders, status wording, Retain and Accept


@pytest.mark.parametrize("value", ["", "  ", "N/A", "-", "TBD"])
def test_placeholder_residual_is_not_reported(bbw, value):
    def edit(t):
        _scenario(t)[TREATMENT]["target_residual_risk_level"] = value
        _row(t)["residual_risk"] = value
    assert _new(bbw, edit) == set()


@pytest.mark.parametrize("rating", ["N/A", ""])
def test_placeholder_rating_needs_no_justification(bbw, rating):
    def edit(t):
        _ratings(t)["Privacy"].update(rating=rating, justification=None)
    assert _new(bbw, edit) == set()


def test_non_string_justification_is_missing(bbw):
    def edit(t):
        _ratings(t)["Safety"]["justification"] = 123
    assert _new(bbw, edit) == {_u(TS, f"{IMPACT}.Safety.justification")}


@pytest.mark.parametrize("status, quoted", [
    ("unassessed until verification.", True), ("Not assessed", True),
    ("Pending verification of CSR-BRK-01.2", True), ("TBD", True),
    ("Residual risk accepted.", False), (None, False)])
def test_status_forms(bbw, status, quoted):
    def edit(t):
        treatment = _scenario(t)[TREATMENT]
        treatment["target_residual_risk_value"] = 3
        if status is None:
            del treatment["residual_risk_status"]
        else:
            treatment["residual_risk_status"] = status
    (f,) = _run(bbw, edit)
    assert ("not assessed yet" in f.claim) is quoted
    if quoted:
        assert f.evidence[1].quote == status


@pytest.mark.parametrize("option", ["Retain", "Accept"])
def test_retained_risk_that_repeats_the_inherent_risk(bbw, option):
    def edit(t):
        s = _scenario(t)
        s[TREATMENT].update(risk_treatment_option=option, target_residual_risk_value=4,
                            target_residual_risk_level="4/5",
                            target_residual_feasibility="Low")
        _row(t).update(residual_risk="4 / 5",
                       residual_feasibility="Low (Min Attack Potential = 15)")
    assert _new(bbw, edit) == set()


def test_retained_risk_below_the_inherent_risk(bbw):
    """Retain with a lower residual risk still needs a verified measure."""
    def edit(t):
        _scenario(t)[TREATMENT].update(risk_treatment_option="Retain",
                                       target_residual_risk_value=2)
    assert _new(bbw, edit) == {_u(TS, f"{TREATMENT}.target_residual_risk_value")}


def test_summary_residual_differs_from_detail(bbw):
    """One finding per symptom: U6 on each value and the step 4 contradiction."""
    def edit(t):
        _scenario(t)[TREATMENT]["target_residual_risk_level"] = "3 / 5"
        _row(t)["residual_risk"] = "2 / 5"
    assert _new(bbw, edit, checks=None) == {
        _u(TS, f"{TREATMENT}.target_residual_risk_level"),
        _u(TS, f"{SUMMARY}.residual_risk"),
        ("contradiction", TS, TS, f"{SUMMARY}.residual_risk")}


def test_labels_without_scores_are_not_scored(bbw):
    def edit(t):
        node = _scenario(t, "TS-BRK-04")["attack_tree"]["children"][0]
        node["attack_potential"] = {"elapsed_time": {"label": "<=1w", "score": None},
                                    "total_score": None, "feasibility_rating": "Low"}
    assert _new(bbw, edit) == set()


def test_ota_residual_value(baseline):
    ota = baseline["ota-adas"]

    def edit(t):
        _scenario(t, "TS-OTA-03")[TREATMENT]["target_residual_feasibility"] = "Low"
    assert _new(ota, edit) == {
        _u("TS-OTA-03", f"{TREATMENT}.target_residual_feasibility", "TS-OTA-03")}
