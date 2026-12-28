"""The rule-based reviewer on the TARA format of the generation pipeline.

The TARA below is written by hand in that format: generated asset IDs, several
linked damage scenarios, and a flat attack tree with gate_nodes and ratings.
"""

import copy
import json

import pytest

from tara_verification.review.evidence import Documents, resolve_finding
from tara_verification.review.rules import review as review_merged
from tara_verification.review.rules.case import Case

ASSET = "ITEM-1:asset:FUNC-01:1"
TS = f"{ASSET}:scenario:1"
TREE = f"{TS}-ROOT"
SUMMARY = "traceability_and_risk_summary"
DAMAGE = "associated_damage_scenario"
DIMENSIONS = ("Safety", "Financial", "Operational", "Privacy")


def _impact(*levels):
    return dict(zip(DIMENSIONS, levels))


ITEM = {
    "item_definition": {"item_id": "ITEM-1", "functions": [{"function_id": "FUNC-01"}]},
    "components": [
        {"component_id": "COMP-A", "instances": [{"instance_id": "COMP-A-1"}]},
        {"component_id": "COMP-B", "instances": [{"instance_id": "COMP-B-1"}]}],
    "interfaces": [{"interface_id": "INT-X", "endpoints": ["COMP-A"]}],
    "connections": [{"connection_id": "CONN-1"}],
    "assets": [
        {"asset_id": "ASSET-01", "parent_component": "COMP-A", "damage_scenarios": [
            {"damage_id": "DS-01",
             "expected_sfop_impact": _impact("Major", "Major", "Moderate", "Negligible")}]},
        {"asset_id": "ASSET-02", "parent_component": "COMP-B", "damage_scenarios": [
            {"damage_id": "DS-02",
             "expected_sfop_impact": _impact("Severe", "Moderate", "Moderate", "Negligible")}]},
    ],
}


def _step(node_id, parent, rating):
    return {"node_id": node_id, "parent_node_id": parent, "node_type": "LEAF_ATTACK_STEP",
            "title": "A step", "target_component": "COMP-A", "target_interface": "INT-X",
            "attack_potential": {"feasibility_rating": rating}}


def _gate(node_id, parent, node_type, rating):
    return {"node_id": node_id, "parent_node_id": parent, "node_type": node_type,
            "aggregated_feasibility": rating}


def _tara():
    """ROOT -> AND-1 -> (OR-1 -> (L1 Medium, L2 High), L3 Low): Low."""
    impacts = _impact("Severe", "Major", "Moderate", "Negligible")
    return {
        "tara_metadata": {"methodology": {
            "impact_levels": ["Negligible", "Moderate", "Major", "Severe"],
            "tree_aggregation_rules": {"AND_gate": "Aggregated via min across child branches.",
                                       "OR_gate": "Aggregated via max across child branches."},
            "risk_matrix": {"Severe": {"High": 5, "Medium": 5, "Low": 4, "Very Low": 3}}}},
        "threat_scenarios_and_attack_trees": [{
            "threat_scenario_id": TS,
            "targeted_asset": {"asset_id": ASSET, "parent_component": "COMP-B",
                               "associated_connections": ["CONN-1"]},
            DAMAGE: {
                "damage_id": "DS-01", "linked_damage_ids": ["DS-01", "DS-02"],
                "impact_ratings": {**{d: {"rating": r, "justification": "Given."}
                                      for d, r in impacts.items()},
                                   "overall_impact_rating": "Severe"}},
            "attack_tree": {
                "node_id": TREE, "node_type": "ROOT_GOAL", "gate": "OR",
                "aggregated_attack_potential_score": None,
                "aggregated_attack_feasibility": "Low", "critical_attack_path": [],
                "children": [_step("L1", "OR-1", "Medium"), _step("L2", "OR-1", "High"),
                             _step("L3", "AND-1", "Low")],
                "gate_nodes": [_gate("OR-1", "AND-1", "OR_GATE", "High"),
                               _gate("AND-1", "ROOT", "AND_GATE", "Low"),
                               _gate("ROOT", None, "ROOT", "Low")]},
            "risk_determination": {
                "overall_impact_rating": "Severe", "aggregated_attack_feasibility": "Low",
                "minimum_attack_potential_score": None, "inherent_risk_value": 4,
                "inherent_risk_level": "4 / 5"},
            "proposed_risk_treatment": {"risk_treatment_option": "Reduce"}}],
        SUMMARY: [{"threat_scenario_id": TS, "asset_id": ASSET, "damage_id": "DS-01",
                   "inherent_impact": "Severe", "inherent_feasibility": "Low",
                   "inherent_risk": "4 / 5", "treatment_decision": "Reduce"}],
    }


def _review(edit=None):
    """Findings per symptom. Every evidence entry must be found in the documents."""
    tara = copy.deepcopy(_tara())
    if edit:
        edit(tara, tara["threat_scenarios_and_attack_trees"][0])
    found = review_merged(Case("test", tara, ITEM, ""), merge=False)
    docs = Documents.from_texts(json.dumps(tara), json.dumps(ITEM), "")
    for f in found:
        assert resolve_finding(f, docs)["all_resolved"], f
    return found


def _keys(findings):
    return {(f.category, f.location.object_id, f.location.field) for f in findings}


def _c(obj, field):
    return "contradiction", obj, field


def _node(s, node_id):
    tree = s["attack_tree"]
    return next(n for n in tree["children"] + tree["gate_nodes"] if n["node_id"] == node_id)


def _set(node_id, key, value):
    return lambda t, s: _node(s, node_id).__setitem__(key, value)


def _rate(node_id, rating):
    return lambda t, s: _node(s, node_id)["attack_potential"].__setitem__(
        "feasibility_rating", rating)


def test_consistent_generated_tara_has_no_finding():
    assert _review() == []


# Generated asset IDs


@pytest.mark.parametrize("asset", ["ITEM-1:asset:FUNC-99:1", "ITEM-2:asset:FUNC-01:1"])
def test_generated_asset_names_this_item_and_a_known_function(asset):
    def edit(t, s):
        s["threat_scenario_id"] = t[SUMMARY][0]["threat_scenario_id"] = "TS-1"
        s["targeted_asset"]["asset_id"] = t[SUMMARY][0]["asset_id"] = asset
    assert _keys(_review(edit)) == {_c("TS-1", "targeted_asset.asset_id"),
                                    _c("TS-1", f"{SUMMARY}.asset_id")}


@pytest.mark.parametrize("asset", ["ITEM-1:asset:FUNC-01", "ITEM-1:asset:FUNC-01:x", "FUNC-01:1",
                                   f"{ASSET}\n"])
def test_malformed_generated_asset(asset):
    assert _c(TS, f"{SUMMARY}.asset_id") in _keys(
        _review(lambda t, s: t[SUMMARY][0].__setitem__("asset_id", asset)))


def test_scenario_id_names_the_targeted_asset():
    def edit(t, s):
        s["targeted_asset"]["asset_id"] = t[SUMMARY][0]["asset_id"] = "ITEM-1:asset:FUNC-01:2"
    assert _keys(_review(edit)) == {_c(TS, "targeted_asset.asset_id")}


def test_generated_id_is_only_an_asset_id():
    found = _keys(_review(lambda t, s: s["targeted_asset"].__setitem__("parent_component", ASSET)))
    assert found == {_c(TS, "targeted_asset.parent_component")}


# Linked damage scenarios


def test_damage_id_is_one_of_the_linked():
    found = _keys(_review(lambda t, s: s[DAMAGE].__setitem__("linked_damage_ids", ["DS-02"])))
    assert _c(TS, f"{DAMAGE}.damage_id") in found


def test_linked_damage_ids_are_defined():
    found = _keys(_review(lambda t, s: s[DAMAGE]["linked_damage_ids"].append("DS-99")))
    assert found == {_c(TS, f"{DAMAGE}.linked_damage_ids")}


@pytest.mark.parametrize("dimension, rating", [("Financial", "Moderate"), ("Privacy", "Major")])
def test_impact_is_the_highest_of_the_linked(dimension, rating):
    field = f"{DAMAGE}.impact_ratings.{dimension}"
    found = _review(lambda t, s: s[DAMAGE]["impact_ratings"][dimension].__setitem__(
        "rating", rating))
    assert _keys(found) == {_c(TS, f"{field}.rating")}
    assert "the highest of DS-01, DS-02" in found[0].claim


@pytest.mark.parametrize("rating, reported", [("Moderate", True), ("Major", False),
                                              ("Severe", False)])
def test_unknown_expected_impact_leaves_a_lower_bound(rating, reported):
    item = copy.deepcopy(ITEM)  # DS-01 expects Major, DS-02 is unknown
    item["assets"][1]["damage_scenarios"][0]["expected_sfop_impact"]["Financial"] = None
    tara = _tara()
    ratings = tara["threat_scenarios_and_attack_trees"][0][DAMAGE]["impact_ratings"]
    ratings["Financial"]["rating"] = rating
    assert bool(review_merged(Case("test", tara, item, ""))) is reported


def test_function_id_with_a_space():
    item, tara = (json.loads(json.dumps(x).replace("FUNC-01", "FUNC 01"))
                  for x in (ITEM, _tara()))
    assert review_merged(Case("test", tara, item, "")) == []


def test_scenario_without_damage_link_is_not_assessed():
    def edit(t, s):
        s[DAMAGE] = {"damage_id": None, "impact_ratings": {
            **{d: {"rating": None, "justification": "No link."} for d in DIMENSIONS},
            "overall_impact_rating": None}}
        s["risk_determination"].update(overall_impact_rating=None, inherent_risk_value=None,
                                       inherent_risk_level=None)
        t[SUMMARY][0].update(damage_id=None, inherent_impact=None, inherent_risk=None)
    assert _review(edit) == []


# Ratings of a flat tree


@pytest.mark.parametrize("edit, expected", [
    (_rate("L2", "Low"), {"OR-1"}),                             # OR takes the highest
    (_rate("L3", "Medium"), {"AND-1"}),                         # AND takes the lowest
    (_set("OR-1", "aggregated_feasibility", "Medium"), {"OR-1"}),
    (_set("AND-1", "aggregated_feasibility", "High"), {"AND-1", "ROOT"}),
    (_set("ROOT", "aggregated_feasibility", "High"), {"ROOT", TREE}),
])
def test_wrong_rating(edit, expected):
    field = {TREE: "aggregated_attack_feasibility"}
    assert _keys(_review(edit)) == {_c(o, field.get(o, "aggregated_feasibility"))
                                    for o in expected}


def test_tree_rating_repeats_the_root_gate():
    found = _keys(_review(lambda t, s: s["attack_tree"].__setitem__(
        "aggregated_attack_feasibility", "High")))
    assert found == {_c(TREE, "aggregated_attack_feasibility"),
                     _c(TS, "risk_determination.aggregated_attack_feasibility")}


def test_rating_case_is_ignored():
    assert _review(_rate("L3", "low")) == []


@pytest.mark.parametrize("rating", ["Extreme", 3, "", ["Low"]])
def test_unknown_rating_is_reported_itself(rating):
    assert _keys(_review(_rate("L1", rating))) == {_c("L1", "attack_potential.feasibility_rating")}
    assert _keys(_review(_set("OR-1", "aggregated_feasibility", rating))) == \
        {_c("OR-1", "aggregated_feasibility")}


@pytest.mark.parametrize("rating", ["Extreme", 3])
def test_unknown_tree_rating(rating):
    assert _c(TREE, "aggregated_attack_feasibility") in _keys(_review(
        lambda t, s: s["attack_tree"].__setitem__("aggregated_attack_feasibility", rating)))


@pytest.mark.parametrize("node_type", ["or_gate", "XOR_GATE", None, 3])
def test_unknown_gate_type(node_type):
    assert _keys(_review(_set("OR-1", "node_type", node_type))) == {_c("OR-1", "node_type")}


def test_unrated_step_is_not_reported_when_the_gate_can_be_right():
    # OR-1 is High through L2. AND-1 is Low, and an unrated L3 can be Low.
    assert _review(_rate("L1", None)) == []
    assert _review(_rate("L3", None)) == []


def test_unrated_step_does_not_hide_an_impossible_rating():
    def edit(t, s):
        _node(s, "L1")["attack_potential"] = None
        _node(s, "OR-1")["aggregated_feasibility"] = "Low"  # but L2 is High
    assert _keys(_review(edit)) == {_c("OR-1", "aggregated_feasibility")}


def test_unrated_step_does_not_hide_an_impossible_minimum():
    def edit(t, s):  # AND-1 can be at most OR-1, which is Medium
        _node(s, "L2")["attack_potential"]["feasibility_rating"] = "Low"
        _node(s, "OR-1")["aggregated_feasibility"] = "Medium"
        _node(s, "L3")["attack_potential"]["feasibility_rating"] = None
        for n in ("AND-1", "ROOT"):
            _node(s, n)["aggregated_feasibility"] = "High"
        s["attack_tree"]["aggregated_attack_feasibility"] = "High"
        s["risk_determination"].update(aggregated_attack_feasibility="High",
                                       inherent_risk_value=5, inherent_risk_level="5 / 5")
        t[SUMMARY][0].update(inherent_feasibility="High", inherent_risk="5 / 5")
    assert _keys(_review(edit)) == {_c("AND-1", "aggregated_feasibility")}


def test_root_with_several_children_takes_the_highest():
    def edit(t, s):
        s["attack_tree"]["children"].append(_step("L4", "ROOT", "Medium"))
    assert _keys(_review(edit)) == {_c("ROOT", "aggregated_feasibility")}


def test_null_gate_rating_is_not_assessed():
    def edit(t, s):
        s["attack_tree"]["gate_nodes"].append(_gate("OR-2", "AND-1", "OR_GATE", None))
    assert _review(edit) == []


def test_tree_rating_case_is_ignored():
    assert _review(_set("ROOT", "aggregated_feasibility", "LOW")) == []


def test_rule_comes_from_the_methodology():
    def edit(t, s):
        t["tara_metadata"]["methodology"]["tree_aggregation_rules"]["AND_gate"] = "The max."
    assert _keys(_review(edit)) == {_c("AND-1", "aggregated_feasibility")}


@pytest.mark.parametrize("text", [None, "Assess all conditions together.", "min or max"])
def test_rule_in_other_words_is_not_applied(text):
    def edit(t, s):
        t["tara_metadata"]["methodology"]["tree_aggregation_rules"]["AND_gate"] = text
        _node(s, "L3")["attack_potential"]["feasibility_rating"] = "Medium"
    assert _review(edit) == []


# Structure of a flat tree


@pytest.mark.parametrize("parent", ["OR-9", "L1", ["OR-1"]])
def test_parent_is_a_gate_of_the_tree(parent):
    assert _c("L2", "parent_node_id") in _keys(_review(_set("L2", "parent_node_id", parent)))


def test_node_without_parent():
    assert _c("L2", "parent_node_id") in _keys(_review(_set("L2", "parent_node_id", None)))
    assert _c("L2", "parent_node_id") in _keys(
        _review(lambda t, s: _node(s, "L2").pop("parent_node_id")))


def test_cycle():
    found = _keys(_review(_set("AND-1", "parent_node_id", "OR-1")))
    assert {_c("AND-1", "parent_node_id"), _c("OR-1", "parent_node_id")} <= found


def test_gate_without_children():
    found = _keys(_review(lambda t, s: s["attack_tree"]["gate_nodes"].append(
        _gate("OR-2", "AND-1", "OR_GATE", "Low"))))
    assert found == {_c("OR-2", "aggregated_feasibility")}


def test_repeated_node_id():
    found = _keys(_review(lambda t, s: s["attack_tree"]["children"].append(
        _step("L3", "AND-1", "Low"))))
    assert found == {_c("L3", "node_id")}


def test_repeated_gate_id_is_not_compared():
    def edit(t, s):  # which of the two gates the steps belong to is unknown
        s["attack_tree"]["gate_nodes"].insert(0, _gate("OR-1", "AND-1", "OR_GATE", "Low"))
    assert _keys(_review(edit)) == {_c("OR-1", "node_id")}


def test_empty_tree_without_a_rating_is_not_assessed():
    def edit(t, s):
        s["attack_tree"].update(gate_nodes=[], children=[], aggregated_attack_feasibility=None)
        s["risk_determination"].update(aggregated_attack_feasibility=None,
                                       inherent_risk_value=None, inherent_risk_level=None)
        t[SUMMARY][0].update(inherent_feasibility=None, inherent_risk=None)
    assert _review(edit) == []


def test_second_root():
    def edit(t, s):
        s["attack_tree"]["children"].append(_step("L4", "ROOT-2", "High"))
        s["attack_tree"]["gate_nodes"].append(_gate("ROOT-2", None, "ROOT", "High"))
    assert _keys(_review(edit)) == {_c("ROOT-2", "parent_node_id")}


@pytest.mark.parametrize("edit", [
    lambda t, s: s["attack_tree"].__setitem__("gate_nodes", None),
    lambda t, s: s["attack_tree"].pop("gate_nodes"),
    lambda t, s: s["attack_tree"].update(gate_nodes=[], children=[]),
    lambda t, s: s["attack_tree"]["gate_nodes"].pop(),
    lambda t, s: [c.pop("parent_node_id") for c in s["attack_tree"]["children"]],
])
def test_tree_that_cannot_be_connected_gives_one_finding(edit):
    assert _keys(_review(edit)) == {_c(TREE, "gate_nodes")}


@pytest.mark.parametrize("instance, expected", [
    ("COMP-A-1", set()), ("COMP-B-1", {("infeasible", "L1", "target_interface")})])
def test_component_instance_is_a_component(instance, expected):
    assert _keys(_review(_set("L1", "target_component", instance))) == expected


def test_component_instance_in_an_interface_field():
    assert _keys(_review(_set("L1", "target_interface", "COMP-A-1"))) == \
        {_c("L1", "target_interface")}


def test_references_of_flat_steps_are_checked():
    found = _keys(_review(_set("L1", "target_component", "COMP-B")))
    assert found == {("infeasible", "L1", "target_interface")}


def test_critical_path_may_name_a_gate():
    path = ["ROOT", "AND-1", "L3"]
    assert _review(lambda t, s: s["attack_tree"].__setitem__("critical_attack_path", path)) == []


@pytest.mark.parametrize("key", ["children", "gate_nodes"])
@pytest.mark.parametrize("value", [[None, 3, "x", []], [{}], []])
def test_odd_shapes_do_not_crash(key, value):
    _review(lambda t, s: s["attack_tree"].__setitem__(key, value))
