"""Step 4 of the rule-based reviewer: summary table and critical path.

Each test copies the baseline, edits values by hand, and checks the findings
that the edit adds. No test calls an injector operator.
"""

import copy

import pytest

from tara_verification.review.rules import review as review_merged
from tara_verification.review.rules.case import Case


def review(case, checks=None):
    """Findings per symptom, before the engine merges them per object."""
    return review_merged(case, checks, merge=False)

SUMMARY = "traceability_and_risk_summary"


def _keys(findings):
    return {(f.category, f.location.scenario_id, f.location.object_id, f.location.field)
            for f in findings}


def _new(inputs, edit):
    """Findings on the edited TARA that the baseline does not have."""
    def run(e):
        tara = copy.deepcopy(inputs.tara)
        if e:
            e(tara)
        return _keys(review(Case("test", tara, inputs.item, inputs.spec_text)))
    return run(edit) - run(None)


def _row(tara, ts):
    return next(r for r in tara[SUMMARY] if r["threat_scenario_id"] == ts)


def _scenario(tara, ts):
    return next(s for s in tara["threat_scenarios_and_attack_trees"]
                if s["threat_scenario_id"] == ts)


def _c(ts, obj, field):
    return ("contradiction", ts, obj, field)


# Rows


def test_missing_row(bbw):
    def edit(t):
        t[SUMMARY] = [r for r in t[SUMMARY] if r["threat_scenario_id"] != "TS-BRK-04"]
    assert _new(bbw, edit) == {_c("TS-BRK-04", "TS-BRK-04", SUMMARY)}


def test_duplicate_row(bbw):
    def edit(t):
        t[SUMMARY].append(copy.deepcopy(_row(t, "TS-BRK-01")))
    assert _new(bbw, edit) == {_c("TS-BRK-01", "TS-BRK-01", SUMMARY)}


def test_row_without_scenario(bbw):
    def edit(t):
        row = copy.deepcopy(_row(t, "TS-BRK-01"))
        row["threat_scenario_id"] = "TS-BRK-09"
        t[SUMMARY].append(row)
    assert _new(bbw, edit) == {_c("TS-BRK-09", "TS-BRK-09", SUMMARY)}


# Values


@pytest.mark.parametrize("key, value", [
    ("asset_id", "ASSET-BRK-02"),
    ("damage_id", "DS-BRK-02"),
    ("inherent_impact", "Major"),
    ("inherent_risk", "5 / 5"),
    ("treatment_decision", "Accept (CG-BRK-01 / CSR-BRK-01.2)"),
])
def test_value_differs_from_detail(bbw, key, value):
    def edit(t):
        _row(t, "TS-BRK-01")[key] = value
    assert _new(bbw, edit) == {_c("TS-BRK-01", "TS-BRK-01", f"{SUMMARY}.{key}")}


def test_detail_change_is_reported_on_the_summary(bbw):
    """A C1a-like edit of the asset gives a reference finding and a summary finding."""
    def edit(t):
        _scenario(t, "TS-BRK-01")["targeted_asset"]["asset_id"] = "ASSET-BRK-02"
    assert _c("TS-BRK-01", "TS-BRK-01", f"{SUMMARY}.asset_id") in _new(bbw, edit)


def test_spacing_of_the_risk_level_is_ignored(bbw):
    def edit(t):
        _row(t, "TS-BRK-01")["inherent_risk"] = "4/5"
    assert _new(bbw, edit) == set()


@pytest.mark.parametrize("text", ["Medium (Min Attack Potential = 15)", "Medium"])
def test_feasibility_band(bbw, text):
    def edit(t):
        _row(t, "TS-BRK-01")["inherent_feasibility"] = text
    assert _new(bbw, edit) == {_c("TS-BRK-01", "TS-BRK-01", f"{SUMMARY}.inherent_feasibility")}


def test_feasibility_score(bbw):
    def edit(t):
        _row(t, "TS-BRK-01")["inherent_feasibility"] = "Low (Min Attack Potential = 16)"
    assert _new(bbw, edit) == {_c("TS-BRK-01", "TS-BRK-01", f"{SUMMARY}.inherent_feasibility")}


@pytest.mark.parametrize("text", ["Low, score 15", 15])
def test_feasibility_that_cannot_be_parsed(bbw, text):
    def edit(t):
        _row(t, "TS-BRK-01")["inherent_feasibility"] = text
    assert _new(bbw, edit) == {_c("TS-BRK-01", "TS-BRK-01", f"{SUMMARY}.inherent_feasibility")}


def test_band_only_form_is_accepted(baseline):
    """TS-OTA-03 states only "High"; the baseline gives no finding (see step 2 tests)."""
    ota = baseline["ota-adas"]

    def edit(t):
        _row(t, "TS-OTA-03")["inherent_feasibility"] = "High (Min Attack Potential = 7)"
    assert _new(ota, edit) == set()


def test_null_on_either_side_is_not_reported(bbw):
    def edit(t):
        _row(t, "TS-BRK-01")["inherent_risk"] = None
        _scenario(t, "TS-BRK-02")["risk_determination"]["inherent_risk_level"] = "4 / 5"
    found = _new(bbw, edit)
    assert not any(f[3] == f"{SUMMARY}.inherent_risk" for f in found)


# Critical path


def test_critical_path_to_a_higher_scored_leaf(bbw):
    """TS-BRK-03: B1 scores 11 and B2 scores 10, so the path must end at B2."""
    def edit(t):
        root = _scenario(t, "TS-BRK-03")["attack_tree"]
        root["critical_attack_path"] = ["AT-BRK-03-ROOT", "AT-BRK-03-B1"]
    assert _new(bbw, edit) == {_c("TS-BRK-03", "AT-BRK-03-ROOT", "critical_attack_path")}


def test_critical_path_on_an_unscored_tree(bbw):
    def edit(t):
        root = _scenario(t, "TS-BRK-04")["attack_tree"]
        root["critical_attack_path"] = ["AT-BRK-04-ROOT", "AT-BRK-04-B1"]
    assert _new(bbw, edit) == {_c("TS-BRK-04", "AT-BRK-04-ROOT", "critical_attack_path")}


def test_tied_children_accept_either_path(bbw):
    def edit(t):
        s = _scenario(t, "TS-BRK-03")
        s["attack_tree"]["children"][0]["attack_potential"]["total_score"] = 10
        s["attack_tree"]["critical_attack_path"] = ["AT-BRK-03-ROOT", "AT-BRK-03-B1"]
    found = _new(bbw, edit)
    assert not any(f[3] == "critical_attack_path" for f in found)


def test_and_gate_is_not_checked(bbw):
    def edit(t):
        root = _scenario(t, "TS-BRK-03")["attack_tree"]
        root["gate"] = "AND"
        root["critical_attack_path"] = ["AT-BRK-03-ROOT", "AT-BRK-03-B1"]
    assert not any(f[3] == "critical_attack_path" for f in _new(bbw, edit))


# All checks together, as ADR 0001 lists the expected violations per operator


RD = "risk_determination"


@pytest.mark.parametrize("edit_rd, expected_fields", [
    # C4 on risk_determination.aggregated_attack_feasibility (matrix value changes)
    ({"aggregated_attack_feasibility": "High"},
     {f"{RD}.aggregated_attack_feasibility", f"{RD}.inherent_risk_value",
      f"{SUMMARY}.inherent_feasibility"}),
    # C4 on the risk value and level, edited together
    ({"inherent_risk_value": 5, "inherent_risk_level": "5 / 5"},
     {f"{RD}.inherent_risk_value", f"{SUMMARY}.inherent_risk"}),
])
def test_risk_edits_match_the_adr_table(bbw, edit_rd, expected_fields):
    def edit(t):
        _scenario(t, "TS-BRK-01")[RD].update(edit_rd)
    assert {f[3] for f in _new(bbw, edit)} == expected_fields


# Review fixes: one finding per defect, and no path decided on bad input


TS3, ROOT3 = "TS-BRK-03", "AT-BRK-03-ROOT"


@pytest.mark.parametrize("path", [
    ["AT-BRK-03-ROOT", "AT-BRK-01-B3"], ["AT-BRK-03-ROOT", 5], [["AT-BRK-03-ROOT"]]])
def test_path_item_outside_the_tree_is_reported_once(bbw, path):
    """The reference check reports it; the lowest-path check stays quiet."""
    def edit(t):
        _scenario(t, TS3)["attack_tree"]["critical_attack_path"] = path
    assert _new(bbw, edit) == {_c(TS3, ROOT3, "critical_attack_path")}
    tara = copy.deepcopy(bbw.tara)
    edit(tara)
    found = review(Case("test", tara, bbw.item, bbw.spec_text))
    assert sum(f.location.field == "critical_attack_path" for f in found) == 1


def test_repeated_path_id_is_quoted_once(bbw):
    def edit(t):
        _scenario(t, TS3)["attack_tree"]["critical_attack_path"] = [
            ROOT3, "AT-BRK-03-B2", "AT-BRK-03-B2"]
    tara = copy.deepcopy(bbw.tara)
    edit(tara)
    (f,) = [f for f in review(Case("test", tara, bbw.item, bbw.spec_text))
            if f.location.field == "critical_attack_path"]
    assert [e.quote for e in f.evidence] == [ROOT3, "AT-BRK-03-B2"]


@pytest.mark.parametrize("score", [10.0, "10", True])
def test_non_integer_child_score_leaves_the_path_undecided(bbw, score):
    def edit(t):
        _scenario(t, TS3)["attack_tree"]["children"][1]["attack_potential"]["total_score"] = score
    assert not any(f[3] == "critical_attack_path" for f in _new(bbw, edit))


def test_children_that_are_not_a_list_leave_the_path_undecided(bbw):
    def edit(t):
        _scenario(t, TS3)["attack_tree"]["children"] = "x"
    assert not any(f[3] == "critical_attack_path" and "lowest" in str(f) for f in _new(bbw, edit))
    tara = copy.deepcopy(bbw.tara)
    edit(tara)
    claims = [f.claim for f in review(Case("test", tara, bbw.item, bbw.spec_text))
              if f.location.field == "critical_attack_path"]
    assert not any("lowest-scored" in c for c in claims)


def test_unscored_inner_node_leaves_the_path_undecided(bbw):
    """B1 becomes an OR node with a null aggregate over a leaf scored 5."""
    def edit(t):
        root = _scenario(t, TS3)["attack_tree"]
        leaf = copy.deepcopy(root["children"][0])
        leaf["node_id"] = "AT-BRK-03-B1.1"
        leaf["attack_potential"]["total_score"] = 5
        root["children"][0] = {"node_id": "AT-BRK-03-B1", "gate": "OR", "children": [leaf],
                               "aggregated_attack_potential_score": None}
        root["critical_attack_path"] = [ROOT3, "AT-BRK-03-B1", "AT-BRK-03-B1.1"]
    assert not any(f[3] == "critical_attack_path" for f in _new(bbw, edit))


def test_nested_or_path_follows_the_lowest_leaf(bbw):
    def edit(t):
        root = _scenario(t, TS3)["attack_tree"]
        leaf = copy.deepcopy(root["children"][0])
        leaf["node_id"] = "AT-BRK-03-B1.1"
        root["children"][0] = {"node_id": "AT-BRK-03-B1", "gate": "OR", "children": [leaf],
                               "aggregated_attack_potential_score": 11}
        root["critical_attack_path"] = [ROOT3, "AT-BRK-03-B1", "AT-BRK-03-B1.1"]
    assert _new(bbw, edit) == {_c(TS3, ROOT3, "critical_attack_path")}


def test_unscored_tree_claim(bbw):
    def edit(t):
        _scenario(t, "TS-BRK-04")["attack_tree"]["critical_attack_path"] = ["AT-BRK-04-ROOT"]
    tara = copy.deepcopy(bbw.tara)
    edit(tara)
    (f,) = [f for f in review(Case("test", tara, bbw.item, bbw.spec_text))
            if f.location.field == "critical_attack_path"]
    assert "should be empty" in f.claim


def test_total_score_edit_also_moves_the_critical_path(bbw):
    """C3 on TS-BRK-03 B2 (10 -> 12): B1 at 11 becomes the lowest. The extra path
    finding is on the same object as the aggregate finding."""
    def edit(t):
        _scenario(t, TS3)["attack_tree"]["children"][1]["attack_potential"]["total_score"] = 12
    found = _new(bbw, edit)
    assert _c(TS3, ROOT3, "critical_attack_path") in found
    assert _c(TS3, ROOT3, "aggregated_attack_potential_score") in found


DS, PC = "associated_damage_scenario.damage_id", "targeted_asset.parent_component"


@pytest.mark.parametrize("part, field, value, fields", [
    # ASSET-BRK-02 is defined, so the asset no longer matches its damage scenario
    # and parent component, and the summary row differs.
    ("targeted_asset", "asset_id", "ASSET-BRK-02", {DS, PC, f"{SUMMARY}.asset_id"}),
    ("associated_damage_scenario", "damage_id", "DS-BRK-02", {DS, f"{SUMMARY}.damage_id"}),
])
def test_c1a_on_the_detail_cascade(bbw, part, field, value, fields):
    def edit(t):
        _scenario(t, "TS-BRK-01")[part][field] = value
    assert _new(bbw, edit) == {_c("TS-BRK-01", "TS-BRK-01", f) for f in fields}


@pytest.mark.parametrize("edit", [
    lambda t: t[SUMMARY].append("row"),
    lambda t: t[SUMMARY].append({"threat_scenario_id": 5}),
    lambda t: t[SUMMARY].append({"threat_scenario_id": ["TS-BRK-01"]}),
    lambda t: _row(t, "TS-BRK-01").update(inherent_feasibility=["Low"], asset_id={}),
    lambda t: t.update(traceability_and_risk_summary={"a": 1}),
    lambda t: t.pop(SUMMARY),
])
def test_unusual_summary_shapes_do_not_crash(bbw, edit):
    tara = copy.deepcopy(bbw.tara)
    edit(tara)
    review(Case("test", tara, bbw.item, bbw.spec_text))


def test_ota_baseline_tree_with_an_unscored_sibling(baseline):
    """TS-OTA-03: B1 is scored and B2 is not, so the path ends at B1."""
    ota = baseline["ota-adas"]

    def edit(t):
        _scenario(t, "TS-OTA-03")["attack_tree"]["critical_attack_path"] = [
            "AT-OTA-03-ROOT", "AT-OTA-03-B2"]
    assert _new(ota, edit) == {_c("TS-OTA-03", "AT-OTA-03-ROOT", "critical_attack_path")}
