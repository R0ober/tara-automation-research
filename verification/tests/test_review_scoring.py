"""Step 3 of the rule-based reviewer: score, band, aggregation, impact and risk.

Each test copies the baseline, edits values by hand, and checks the findings
that the edit adds. No test calls an injector operator.
"""

import copy

import pytest

from tara_verification.review.rules import scoring
from tara_verification.review.rules import review as review_merged
from tara_verification.review.rules.case import Case


def review(case, checks=None):
    """Findings per symptom, before the engine merges them per object."""
    return review_merged(case, checks, merge=False)

TS = "TS-BRK-01"
LEAF = "AT-BRK-01-B3"
ROOT = "AT-BRK-01-ROOT"
RD = "risk_determination"
IMPACT = "associated_damage_scenario.impact_ratings"


def _keys(findings):
    return {(f.category, f.location.scenario_id, f.location.object_id, f.location.field)
            for f in findings}


def _new(inputs, edit):
    """Findings of the step 3 checks on the edited TARA that the baseline does not
    have. The summary findings that the same edits cause are tested in step 4."""
    def run(e):
        tara = copy.deepcopy(inputs.tara)
        if e:
            e(tara)
        return _keys(review(Case("test", tara, inputs.item, inputs.spec_text),
                            checks=scoring.CHECKS))
    return run(edit) - run(None)


def _c(obj, field, ts=TS):
    return ("contradiction", ts, obj, field)


def _scenario(tara, ts=TS):
    return next(s for s in tara["threat_scenarios_and_attack_trees"]
                if s["threat_scenario_id"] == ts)


def _leaf(tara):
    return _scenario(tara)["attack_tree"]["children"][0]


# Scored nodes (C3, C4)


def test_factor_score_breaks_its_label_and_the_total(bbw):
    def edit(t):
        _leaf(t)["attack_potential"]["elapsed_time"]["score"] = 4
    assert _new(bbw, edit) == {_c(LEAF, "attack_potential.elapsed_time.score"),
                               _c(LEAF, "attack_potential.total_score")}


def test_factor_label_without_score(bbw):
    """A new label with the old score: the label and the score disagree, the sum holds."""
    def edit(t):
        _leaf(t)["attack_potential"]["elapsed_time"]["label"] = "<=1m"
    assert _new(bbw, edit) == {_c(LEAF, "attack_potential.elapsed_time.score")}


def test_total_score_breaks_the_sum_and_the_aggregate(bbw):
    """16 stays in the Low band, so only the sum and the OR aggregate break."""
    def edit(t):
        _leaf(t)["attack_potential"]["total_score"] = 16
    assert _new(bbw, edit) == {_c(LEAF, "attack_potential.total_score"),
                               _c(ROOT, "aggregated_attack_potential_score")}


def test_node_band(bbw):
    def edit(t):
        _leaf(t)["attack_potential"]["feasibility_rating"] = "Medium"
    assert _new(bbw, edit) == {_c(LEAF, "attack_potential.feasibility_rating")}


def test_non_integer_score_is_not_a_crash(bbw):
    def edit(t):
        _leaf(t)["attack_potential"]["elapsed_time"]["score"] = "1"
    assert _new(bbw, edit) == set()


# Aggregation (C4)


def test_root_band_breaks_the_risk_determination_copy(bbw):
    def edit(t):
        _scenario(t)["attack_tree"]["aggregated_attack_feasibility"] = "Medium"
    assert _new(bbw, edit) == {_c(ROOT, "aggregated_attack_feasibility"),
                               _c(TS, f"{RD}.aggregated_attack_feasibility")}


def test_or_aggregate_without_scored_children(baseline):
    ota = baseline["ota-adas"]

    def edit(t):
        _scenario(t, "TS-OTA-01")["attack_tree"]["aggregated_attack_potential_score"] = 7
    assert _new(ota, edit) == {
        _c("AT-OTA-01-ROOT", "aggregated_attack_potential_score", "TS-OTA-01")}


# Risk determination (C4)


def test_risk_feasibility_breaks_the_copy_and_the_risk(bbw):
    """Severe and High give risk 5 in the matrix, but the stated risk is 4."""
    def edit(t):
        _scenario(t)[RD]["aggregated_attack_feasibility"] = "High"
    assert _new(bbw, edit) == {_c(TS, f"{RD}.aggregated_attack_feasibility"),
                               _c(TS, f"{RD}.inherent_risk_value")}


def test_risk_value_and_level_edited_together(bbw):
    def edit(t):
        _scenario(t)[RD].update(inherent_risk_value=5, inherent_risk_level="5 / 5")
    assert _new(bbw, edit) == {_c(TS, f"{RD}.inherent_risk_value")}


@pytest.mark.parametrize("level", ["3 / 5", "4 / 4", "high"])
def test_risk_level(bbw, level):
    def edit(t):
        _scenario(t)[RD]["inherent_risk_level"] = level
    assert _new(bbw, edit) == {_c(TS, f"{RD}.inherent_risk_level")}


def test_minimum_score_copy(bbw):
    def edit(t):
        _scenario(t)[RD]["minimum_attack_potential_score"] = 14
    assert _new(bbw, edit) == {_c(TS, f"{RD}.minimum_attack_potential_score")}


def test_null_risk_is_not_reported(bbw):
    """TS-BRK-02 has an intentional null risk (B6); a null risk elsewhere is also quiet."""
    def edit(t):
        _scenario(t)[RD].update(inherent_risk_value=None, inherent_risk_level=None)
    assert _new(bbw, edit) == set()


# Impact (C4, C6)


def test_overall_impact_breaks_the_highest_and_the_copy(bbw):
    def edit(t):
        _scenario(t)["associated_damage_scenario"]["impact_ratings"]["overall_impact_rating"] = \
            "Major"
    assert _new(bbw, edit) == {_c(TS, f"{IMPACT}.overall_impact_rating"),
                               _c(TS, f"{RD}.overall_impact_rating")}


def test_impact_differs_from_item_definition(bbw):
    """C6: Financial is Major in the item definition. Severe keeps the overall impact."""
    def edit(t):
        _scenario(t)["associated_damage_scenario"]["impact_ratings"]["Financial"]["rating"] = \
            "Severe"
    found = _new(bbw, edit)
    assert found == {_c(TS, f"{IMPACT}.Financial.rating")}


# Review fixes and coverage gaps


@pytest.mark.parametrize("score, band", [
    (0, "High"), (9, "High"), (10, "Medium"), (13, "Medium"), (14, "Low"), (19, "Low"),
    (20, "Very Low"), (24, "Very Low"), (25, "Very Low"), (40, "Very Low"),
    (-1, None), (True, None), ("9", None)])
def test_band_boundaries(bbw, score, band):
    assert scoring.Methodology(bbw.tara).band(score) == band


@pytest.mark.parametrize("mapping, score, band", [
    ({"0–9": "High"}, 9, "High"),
    ({"0—9": "High"}, 0, "High"),
    ({"≥25": "Very Low"}, 25, "Very Low"),
    ({"≤9": "High"}, 9, "High"),
    ({"25+": "Very Low"}, 30, "Very Low"),
    ({">24": "Very Low"}, 24, None),
])
def test_band_keys_are_normalized(mapping, score, band):
    tara = {"tara_metadata": {"methodology": {"feasibility_mapping": mapping}}}
    assert scoring.Methodology(tara).band(score) == band


def test_node_without_id_is_located_by_its_path(bbw):
    def edit(t):
        del _leaf(t)["node_id"]
        _leaf(t)["attack_potential"]["feasibility_rating"] = "Medium"
    assert _new(bbw, edit) == {
        _c(TS, "attack_tree.children.attack_potential.feasibility_rating")}


def test_total_adds_the_node_s_own_factors(bbw):
    def edit(t):
        _leaf(t)["attack_potential"]["extra_factor"] = {"label": "x", "score": 2}
    assert _new(bbw, edit) == {_c(LEAF, "attack_potential.total_score")}


def test_non_integer_table_value_is_not_compared(bbw):
    def edit(t):
        t["tara_metadata"]["methodology"]["attack_potential_parameters"]["elapsed_time"][
            "<=1w"] = "1"
        _leaf(t)["attack_potential"]["elapsed_time"]["score"] = 4
    assert _new(bbw, edit) == {_c(LEAF, "attack_potential.total_score")}


TS3, ROOT3, B1 = "TS-BRK-03", "AT-BRK-03-ROOT", "AT-BRK-03-B1"


def _nest(t):
    """Make B1 an OR node over a copy of the old B1 leaf (score 11)."""
    root = _scenario(t, TS3)["attack_tree"]
    leaf = copy.deepcopy(root["children"][0])
    leaf["node_id"] = "AT-BRK-03-B1.1"
    root["children"][0] = {"node_id": B1, "gate": "OR", "children": [leaf],
                           "aggregated_attack_potential_score": 11,
                           "aggregated_attack_feasibility": "Medium"}
    return root["children"][0]


def test_nested_or_tree_is_consistent(bbw):
    assert _new(bbw, _nest) == set()


def test_nested_or_aggregate_breaks_itself_and_its_parent(bbw):
    def edit(t):
        _nest(t).update(aggregated_attack_potential_score=9,
                        aggregated_attack_feasibility="High")
    assert _new(bbw, edit) == {_c(B1, "aggregated_attack_potential_score", TS3),
                               _c(ROOT3, "aggregated_attack_potential_score", TS3)}


def test_unscored_child_is_left_out_of_the_minimum(bbw):
    def edit(t):
        root = _scenario(t, TS3)["attack_tree"]
        root["children"][0]["attack_potential"].update(total_score=None,
                                                       feasibility_rating=None)
        root["aggregated_attack_potential_score"] = 11
        root["aggregated_attack_feasibility"] = "Medium"
    assert _new(bbw, edit) == {_c(ROOT3, "aggregated_attack_potential_score", TS3),
                               _c(TS3, f"{RD}.minimum_attack_potential_score", TS3)}


def test_non_integer_child_score_skips_the_aggregate(bbw):
    def edit(t):
        root = _scenario(t, TS3)["attack_tree"]
        root["children"][0]["attack_potential"]["total_score"] = "11"
        root["aggregated_attack_potential_score"] = 12
    # Only the copy in risk_determination breaks; the OR rule is not applied.
    assert _new(bbw, edit) == {_c(TS3, f"{RD}.minimum_attack_potential_score", TS3)}


def test_band_without_scored_children(baseline):
    ota = baseline["ota-adas"]

    def edit(t):
        _scenario(t, "TS-OTA-01")["attack_tree"]["aggregated_attack_feasibility"] = "High"
    assert _new(ota, edit) == {
        _c("AT-OTA-01-ROOT", "aggregated_attack_feasibility", "TS-OTA-01")}


def test_risk_copy_of_an_unscored_tree(baseline):
    ota = baseline["ota-adas"]

    def edit(t):
        _scenario(t, "TS-OTA-01")[RD]["minimum_attack_potential_score"] = 7
    assert _new(ota, edit) == {
        _c("TS-OTA-01", f"{RD}.minimum_attack_potential_score", "TS-OTA-01")}


@pytest.mark.parametrize("value", [15.0, "15"])
def test_risk_copy_needs_the_same_type(bbw, value):
    def edit(t):
        _scenario(t)[RD]["minimum_attack_potential_score"] = value
    assert _new(bbw, edit) == {_c(TS, f"{RD}.minimum_attack_potential_score")}


def _ratings(t):
    return _scenario(t)["associated_damage_scenario"]["impact_ratings"]


def test_overall_below_a_known_rating_with_nulls(bbw):
    def edit(t):
        r = _ratings(t)
        r["Safety"]["rating"] = r["Operational"]["rating"] = None
        r[OVERALL] = "Moderate"
    assert _new(bbw, edit) == {_c(TS, f"{IMPACT}.{OVERALL}"), _c(TS, f"{RD}.{OVERALL}")}


def test_overall_above_the_known_ratings_with_nulls(bbw):
    """Financial is Major, but a null rating may be the Severe one."""
    def edit(t):
        r = _ratings(t)
        r["Safety"]["rating"] = r["Operational"]["rating"] = None
    assert _new(bbw, edit) == set()


OVERALL = "overall_impact_rating"


@pytest.mark.parametrize("dimension, rating", [
    ("Safety", "Moderate"), ("Financial", "Negligible"), ("Operational", "Major"),
    ("Privacy", "Major")])
def test_each_impact_is_compared_with_the_item_definition(bbw, dimension, rating):
    def edit(t):
        _ratings(t)[dimension]["rating"] = rating
    assert _c(TS, f"{IMPACT}.{dimension}.rating") in _new(bbw, edit)
