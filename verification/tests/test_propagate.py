"""B2: propagate() recomputes every structured value that follows from an edit."""

import copy
import inspect

import pytest

from tara_verification.contract import Defect, Effect, Evidence, Location
from tara_verification.injection import propagate as propagate_module
from tara_verification.injection.operators.base import mutate
from tara_verification.injection.index import iter_nodes
from tara_verification.injection.pointer import get_at, set_at
from tara_verification.injection.propagate import (
    SCENARIOS, SUMMARY, PropagationError, propagate,
)
from tara_verification.injection.validate import check_case, violations

RD = "risk_determination"


def apply(tara, changes):
    doc = copy.deepcopy(tara)
    for ptr, value in changes:
        set_at(doc, ptr, value)
    return doc


def scored_steps(tara):
    """(pointer, node) of every node with an attack_potential."""
    out = []

    def walk(ptr, node):
        if isinstance(node.get("attack_potential"), dict):
            out.append((ptr, node))
        for j, c in enumerate(node.get("children") or []):
            walk((*ptr, "children", j), c)

    for i, s in enumerate(tara[SCENARIOS]):
        walk((SCENARIOS, i, "attack_tree"), s["attack_tree"])
    return out


def label_changes(tara):
    """Every single factor-label change on every scored step."""
    factors = tara["tara_metadata"]["methodology"]["attack_potential_parameters"]
    for ptr, node in scored_steps(tara):
        for f, table in factors.items():
            for label in table:
                if label != node["attack_potential"][f]["label"]:
                    yield ((*ptr, "attack_potential", f, "label"), label)


def scenario_ptr(tara, ts):
    (i,) = [i for i, s in enumerate(tara[SCENARIOS]) if s["threat_scenario_id"] == ts]
    return (SCENARIOS, i)


def test_baselines_are_fixed_points(baseline):
    for system, i in baseline.items():
        assert propagate(i.tara, []) == [], system


def test_every_label_change_leaves_no_m_violation(baseline):
    n = 0
    for system, i in baseline.items():
        base_v = violations(i.tara, i.item)
        for change in label_changes(i.tara):
            changes = propagate(i.tara, [change])
            mutant = apply(i.tara, changes)
            assert violations(mutant, i.item) == base_v, (system, change)
            assert changes[0] == change
            n += 1
    assert n > 50


def test_input_is_not_changed(bbw):
    before = copy.deepcopy(bbw.tara)
    propagate(bbw.tara, [next(label_changes(bbw.tara))])
    assert bbw.tara == before


def test_a_lower_total_reaches_the_risk_and_the_summary(bbw):
    # AT-BRK-01-B3 is the only scored step of TS-BRK-01 (total 15, Low, risk 4).
    s = scenario_ptr(bbw.tara, "TS-BRK-01")
    leaf = (*s, "attack_tree", "children", 0)
    assert get_at(bbw.tara, (*leaf, "node_id")) == "AT-BRK-01-B3"
    ap = (*leaf, "attack_potential")
    changes = dict(propagate(bbw.tara, [((*ap, "equipment", "label"), "Standard")]))
    mutant = apply(bbw.tara, changes.items())
    total = get_at(mutant, (*ap, "total_score"))
    assert total < 15
    tree = get_at(mutant, (*s, "attack_tree"))
    assert tree["aggregated_attack_potential_score"] == total
    rd = get_at(mutant, (*s, RD))
    assert rd["minimum_attack_potential_score"] == total
    assert rd["aggregated_attack_feasibility"] == get_at(mutant, (*ap, "feasibility_rating"))
    matrix = bbw.tara["tara_metadata"]["methodology"]["risk_matrix"]
    assert rd["inherent_risk_value"] == matrix["Severe"][rd["aggregated_attack_feasibility"]]
    (row,) = [r for r in mutant[SUMMARY] if r["threat_scenario_id"] == "TS-BRK-01"]
    assert row["inherent_feasibility"] == \
        f"{rd['aggregated_attack_feasibility']} (Min Attack Potential = {total})"
    assert row["inherent_risk"] == rd["inherent_risk_level"]


def test_prose_is_not_touched(baseline):
    prose = ("scoring_basis", "technical_detail", "justification", "risk_determination_rationale",
             "treatment_decision", "title")
    for i in baseline.values():
        for change in label_changes(i.tara):
            for ptr, _ in propagate(i.tara, [change]):
                assert ptr[-1] not in prose, ptr


def test_only_structured_fields_change(baseline):
    allowed = {"label", "score", "total_score", "feasibility_rating",
               "aggregated_attack_potential_score", "aggregated_attack_feasibility",
               "critical_attack_path", "minimum_attack_potential_score",
               "inherent_risk_value", "inherent_risk_level", "overall_impact_rating",
               "inherent_impact", "inherent_feasibility", "inherent_risk"}
    seen = set()
    for i in baseline.values():
        for change in label_changes(i.tara):
            seen |= {[k for k in ptr if isinstance(k, str)][-1]
                     for ptr, _ in propagate(i.tara, [change])}
    assert seen <= allowed
    assert {"total_score", "aggregated_attack_potential_score", "inherent_risk_value",
            "inherent_feasibility"} <= seen


def test_an_open_risk_stays_open(bbw):
    # TS-BRK-02 is scored but its risk value is null (an open assessment).
    s = scenario_ptr(bbw.tara, "TS-BRK-02")
    assert get_at(bbw.tara, (*s, RD, "inherent_risk_value")) is None
    for change in label_changes(bbw.tara):
        if change[0][:2] == s:
            mutant = apply(bbw.tara, propagate(bbw.tara, [change]))
            assert get_at(mutant, (*s, RD, "inherent_risk_value")) is None
            assert get_at(mutant, (*s, RD, "inherent_risk_level")) is None


def test_the_critical_path_follows_the_new_lowest_step(bbw):
    moved = 0
    for change in label_changes(bbw.tara):
        s = change[0][:2]
        before = get_at(bbw.tara, (*s, "attack_tree", "critical_attack_path"))
        mutant = apply(bbw.tara, propagate(bbw.tara, [change]))
        after = get_at(mutant, (*s, "attack_tree", "critical_attack_path"))
        if after != before:
            moved += 1
            low = get_at(mutant, (*s, "attack_tree", "aggregated_attack_potential_score"))
            (leaf,) = [n for n in iter_nodes(get_at(mutant, (*s, "attack_tree")))
                       if n["node_id"] == after[-1]]
            assert leaf["attack_potential"]["total_score"] == low
    assert moved > 0


def test_impact_change_reaches_the_summary(bbw):
    """Only R-SFOP may be new: a rating that differs from the item
    definition's expected impact is itself the inconsistency."""
    s = scenario_ptr(bbw.tara, "TS-BRK-01")
    ratings = (*s, "associated_damage_scenario", "impact_ratings")
    dims = [k for k in get_at(bbw.tara, ratings) if k != "overall_impact_rating"]
    change = ((*ratings, dims[0], "rating"), "Negligible")
    mutant = apply(bbw.tara, propagate(bbw.tara, [change]))
    new = violations(mutant, bbw.item) - violations(bbw.tara, bbw.item)
    assert {v.rule for v in new} <= {"R-SFOP"}


def test_does_not_use_the_validator():
    src = inspect.getsource(propagate_module)
    assert "import" not in "".join(line for line in src.splitlines() if "validate" in line)


# --- review fixes ---------------------------------------------------------------

def l_defect(tara, edits):
    s = tara[SCENARIOS][0]
    return Defect(defect_id="d1", category="unsupported", operator="C7", tier="L",
                  origin="synthetic", policy="propagated",
                  location=Location(s["threat_scenario_id"], s["threat_scenario_id"],
                                    "risk_determination"),
                  accepted_locations=(),
                  evidence=(Evidence("tara", s["threat_scenario_id"], "threat_scenario_id",
                                     s["threat_scenario_id"]),),
                  effect=Effect(False, False), edits=edits)


def test_every_propagated_change_passes_check_case(baseline):
    """The declared edits must equal the validator's changed pointers, also
    when the critical path moves (a list of the same length)."""
    for system, i in baseline.items():
        for change in label_changes(i.tara):
            mutant, edits = mutate(i.tara, propagate(i.tara, [change]))
            assert check_case(i.tara, mutant, i.item, [l_defect(i.tara, edits)], set(),
                              i.spec_text) == [], (system, change)


def test_a_moved_path_is_reported_element_by_element(bbw):
    s = scenario_ptr(bbw.tara, "TS-BRK-03")  # B2 (10) is lowest, B1 has 11
    b1 = (*s, "attack_tree", "children", 0, "attack_potential")
    changes = propagate(bbw.tara, [((*b1, "specialist_expertise", "label"), "Layman")])
    path = [(ptr, v) for ptr, v in changes if "critical_attack_path" in ptr]
    assert path == [((*s, "attack_tree", "critical_attack_path", 1), "AT-BRK-03-B1")]


def test_a_source_on_a_computed_field_is_refused(bbw):
    ap = (*scenario_ptr(bbw.tara, "TS-BRK-01"), "attack_tree", "children", 0,
          "attack_potential")
    with pytest.raises(PropagationError, match="computed"):
        propagate(bbw.tara, [((*ap, "total_score"), 99)])


def test_an_unknown_label_is_refused(bbw):
    ap = (*scenario_ptr(bbw.tara, "TS-BRK-01"), "attack_tree", "children", 0,
          "attack_potential")
    with pytest.raises(PropagationError, match="not a equipment label"):
        propagate(bbw.tara, [((*ap, "equipment", "label"), "Laser")])


def test_an_inconsistent_baseline_is_refused(bbw):
    t = copy.deepcopy(bbw.tara)
    s = scenario_ptr(t, "TS-BRK-02")
    set_at(t, (*s, RD, "minimum_attack_potential_score"), 99)
    with pytest.raises(PropagationError, match="not consistent"):
        propagate(t, [])


def test_a_score_outside_every_band_is_refused(bbw):
    t = copy.deepcopy(bbw.tara)
    del t["tara_metadata"]["methodology"]["feasibility_mapping"]["14-19"]  # B3 scores 15
    with pytest.raises(PropagationError, match="no feasibility band"):
        propagate(t, [])


# --- synthetic trees -------------------------------------------------------------

def step(bbw, nid, **labels):
    """A scored step with B3's factors, some labels replaced; its scores and
    band are filled in by propagation."""
    ap = copy.deepcopy(bbw.tara[SCENARIOS][0]["attack_tree"]["children"][0]["attack_potential"])
    for f, label in labels.items():
        ap[f]["label"] = label
    return {"node_id": nid, "attack_potential": ap}


def inner(nid, gate, children, **extra):
    return {"node_id": nid, "gate": gate, "aggregated_attack_potential_score": None,
            "aggregated_attack_feasibility": None, **extra, "children": children}


def synthetic(bbw, tree):
    """bbw with TS-BRK-01's tree replaced, then made consistent."""
    t = copy.deepcopy(bbw.tara)
    s = scenario_ptr(t, "TS-BRK-01")
    set_at(t, (*s, "attack_tree"), tree)
    doc = propagate_module._recompute(propagate_module._Doc(t))
    assert propagate(doc.data, []) == []
    return doc.data, s


def score(node):
    return node["attack_potential"]["total_score"]


def test_and_gate_takes_its_own_total_and_a_null_path_stays_null(bbw):
    a = inner("A", "AND", [step(bbw, "A1", equipment="Standard"), step(bbw, "A2")],
              attack_potential=step(bbw, "x", elapsed_time=">6m")["attack_potential"])
    tree = inner("R", "OR", [a, step(bbw, "B")], critical_attack_path=None)
    t, s = synthetic(bbw, tree)
    root = get_at(t, (*s, "attack_tree"))
    a = root["children"][0]
    assert a["aggregated_attack_potential_score"] == score(a)
    assert score(a) != min(score(c) for c in a["children"])
    assert root["aggregated_attack_potential_score"] == min(score(a), score(root["children"][1]))
    assert root["critical_attack_path"] is None


def test_a_change_stops_at_a_scored_inner_node(bbw):
    a = inner("A", "AND", [step(bbw, "A1"), step(bbw, "A2")],
              attack_potential=step(bbw, "x", elapsed_time=">6m")["attack_potential"])
    tree = inner("R", "OR", [a, step(bbw, "B")], critical_attack_path=["R", "B"])
    t, s = synthetic(bbw, tree)
    a1 = (*s, "attack_tree", "children", 0, "children", 0, "attack_potential")
    changes = propagate(t, [((*a1, "equipment", "label"), "Standard")])
    assert all(ptr[:len(a1)] == a1 for ptr, _ in changes)  # nothing above A1 changes


def test_a_tied_path_is_kept(bbw):
    tree = inner("R", "OR", [step(bbw, "A"), step(bbw, "B")], critical_attack_path=["R", "B"])
    t, s = synthetic(bbw, tree)
    assert get_at(t, (*s, "attack_tree", "critical_attack_path")) == ["R", "B"]


def test_a_nested_or_moves_the_path_to_the_new_lowest_leaf(bbw):
    tree = inner("R", "OR", [inner("A", "OR", [step(bbw, "A1"), step(bbw, "A2")]),
                             step(bbw, "B")], critical_attack_path=["R", "B"])
    t, s = synthetic(bbw, tree)
    a2 = (*s, "attack_tree", "children", 0, "children", 1, "attack_potential")
    mutant = apply(t, propagate(t, [((*a2, "equipment", "label"), "Standard")]))
    root = get_at(mutant, (*s, "attack_tree"))
    assert root["critical_attack_path"] == ["R", "A", "A2"]
    assert root["aggregated_attack_potential_score"] == score(root["children"][0]["children"][1])


def test_an_unscored_tree_stays_unscored(baseline):
    i = baseline["ota-adas"]
    s = scenario_ptr(i.tara, "TS-OTA-01")
    for change in label_changes(i.tara):
        mutant = apply(i.tara, propagate(i.tara, [change]))
        assert get_at(mutant, (*s, RD)) == get_at(i.tara, (*s, RD))
