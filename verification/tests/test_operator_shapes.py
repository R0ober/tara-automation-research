"""C3 and C4 on attack-tree shapes that the baselines do not have.

The baselines have only a root with leaf children. These trees add a scored
root, a three-level tree and an AND node with its own attack potential. Every
candidate must pass validation, so each expected violation set is exact.
"""

import copy

import pytest

from tara_verification.injection.operators import Candidate, Skip, apply, make_context
from tara_verification.injection.sites import enumerate_sites
from tara_verification.injection.validate import Violation, check_case

TS = "TS-BRK-01"
SEED = 295
AGG = "aggregated_attack_potential_score"
BAND = "aggregated_attack_feasibility"
TOTAL = "attack_potential.total_score"


def leaf(bbw, node_id):
    """A copy of the baseline leaf AT-BRK-01-B3 (total 15, band Low)."""
    (s,) = [s for s in bbw.tara["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == TS]
    node = copy.deepcopy(s["attack_tree"]["children"][0])
    node["node_id"] = node_id
    return node


def with_tree(bbw, tree):
    tara = copy.deepcopy(bbw.tara)
    (s,) = [s for s in tara["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == TS]
    s["attack_tree"] = tree
    return tara


def run(bbw, tara):
    ctx = make_context(tara, bbw.item)
    results = [apply(ctx, site, SEED) for site in enumerate_sites(tara, [TS], ["C3", "C4"])]
    for r in results:
        assert isinstance(r, Candidate), (r.site, getattr(r, "reason", None))
        assert check_case(tara, r.mutant, bbw.item, [r.defect], set(r.expected),
                          bbw.spec_text) == [], r.site
    return results


def node(node_id, gate, children, score=15, band="Low", **extra):
    return {"node_id": node_id, "node_type": "INTERMEDIATE", "gate": gate,
            "title": node_id, AGG: score, BAND: band, "children": children, **extra}


def by(results, field, object_id):
    (r,) = [r for r in results if r.site.field == field and r.site.object_id == object_id]
    return r


def test_scored_root(bbw):
    """R1: the root itself carries the attack potential. C3 used to look for a
    parent four pointer steps up and crashed."""
    root = leaf(bbw, "AT-BRK-01-ROOT")
    root.update({AGG: 15, BAND: "Low"})  # what risk_determination reads
    results = run(bbw, with_tree(bbw, root))
    r = by(results, TOTAL, "AT-BRK-01-ROOT")
    assert r.expected == {Violation("R-SUM", "AT-BRK-01-ROOT", TOTAL)}


@pytest.fixture
def three_levels(bbw):
    mid = node("AT-BRK-01-M1", "OR", [leaf(bbw, "AT-BRK-01-B3"), leaf(bbw, "AT-BRK-01-B4")])
    root = node("AT-BRK-01-ROOT", "OR", [mid, leaf(bbw, "AT-BRK-01-B5")])
    return with_tree(bbw, root)


def test_three_level_tree(bbw, three_levels):
    results = run(bbw, three_levels)
    # R2: a band edit on an inner node breaks only that node's band rule.
    r = by(results, BAND, "AT-BRK-01-M1")
    assert r.expected == {Violation("R-BAND", "AT-BRK-01-M1", BAND)}
    assert r.defect.effect.risk_changed is False
    # The root band still also breaks risk_determination.
    r = by(results, BAND, "AT-BRK-01-ROOT")
    assert Violation("R-AGG", TS, "risk_determination." + BAND) in r.expected


def test_total_edit_checks_the_real_parent_and_its_other_children(bbw, three_levels):
    """B3 and its sibling B4 both score 15. Lowering B3 breaks M1's OR
    aggregate; raising it does not, because B4 still gives the minimum."""
    ctx = make_context(three_levels, bbw.item)
    (site,) = [s for s in enumerate_sites(three_levels, [TS], ["C3"])
               if s.field == TOTAL and s.object_id == "AT-BRK-01-B3"]
    seen = set()
    for seed in range(40):
        r = apply(ctx, site, seed)
        new = r.defect.edits[0].after
        parent_breaks = Violation("R-AGG", "AT-BRK-01-M1", AGG) in r.expected
        assert parent_breaks == (new < 15), new
        assert check_case(three_levels, r.mutant, bbw.item, [r.defect], set(r.expected),
                          bbw.spec_text) == [], new
        seen.add(parent_breaks)
    assert seen == {True, False}


def test_and_node_with_its_own_attack_potential(bbw):
    """An AND node states its own total as its aggregate, so editing that total
    breaks the node's aggregate as well as its sum."""
    and_node = node("AT-BRK-01-A1", "AND", [leaf(bbw, "AT-BRK-01-B3"),
                                            leaf(bbw, "AT-BRK-01-B4")],
                    attack_potential=copy.deepcopy(leaf(bbw, "x")["attack_potential"]))
    root = node("AT-BRK-01-ROOT", "OR", [and_node])
    results = run(bbw, with_tree(bbw, root))
    r = by(results, TOTAL, "AT-BRK-01-A1")
    assert {Violation("R-SUM", "AT-BRK-01-A1", TOTAL),
            Violation("R-AGG", "AT-BRK-01-A1", AGG)} <= r.expected


def test_defect_takes_category_tier_and_policy(bbw):
    from tara_verification.injection.operators.base import defect
    from tara_verification.contract import Effect
    (site,) = enumerate_sites(bbw.tara, [TS], ["C4"])[:1]
    d = defect(site, operator="X", origin="synthetic", edits=(), evidence=[],
               effect=Effect(False, False))
    assert (d.category, d.tier, d.policy) == ("contradiction", "M", "local")
    d = defect(site, operator="X", origin="synthetic", edits=(), evidence=[],
               effect=Effect(False, False), category="unsupported", tier="L",
               policy="propagated")
    assert (d.category, d.tier, d.policy) == ("unsupported", "L", "propagated")


def test_an_edit_never_repairs_an_inconsistent_parent(bbw):
    """The root states 14, but its only child scores 15: R-AGG is a baseline
    violation. Editing the child to 14 would remove it, which validation
    rejects, so 14 is never chosen."""
    root = node("AT-BRK-01-ROOT", "OR", [leaf(bbw, "AT-BRK-01-B3")], score=14)
    tara = with_tree(bbw, root)
    ctx = make_context(tara, bbw.item)
    (site,) = [s for s in enumerate_sites(tara, [TS], ["C3"])
               if s.field == TOTAL and s.object_id == "AT-BRK-01-B3"]
    for seed in range(60):
        r = apply(ctx, site, seed)
        assert r.defect.edits[0].after != 14
        assert Violation("R-AGG", "AT-BRK-01-ROOT", AGG) not in r.expected
        assert check_case(tara, r.mutant, bbw.item, [r.defect], set(r.expected),
                          bbw.spec_text) == []


def test_and_parent_never_breaks(bbw):
    root = node("AT-BRK-01-ROOT", "OR", [
        node("AT-BRK-01-A1", "AND", [leaf(bbw, "AT-BRK-01-B3"), leaf(bbw, "AT-BRK-01-B4")])])
    results = run(bbw, with_tree(bbw, root))
    assert by(results, TOTAL, "AT-BRK-01-B3").expected == {
        Violation("R-SUM", "AT-BRK-01-B3", TOTAL)}


def test_scored_or_inner_node(bbw):
    """A scored OR node counts for its parent with its own total."""
    mid = node("AT-BRK-01-M1", "OR", [leaf(bbw, "AT-BRK-01-B3")],
               attack_potential=copy.deepcopy(leaf(bbw, "x")["attack_potential"]))
    run(bbw, with_tree(bbw, node("AT-BRK-01-ROOT", "OR", [mid, leaf(bbw, "AT-BRK-01-B4")])))


def test_scored_or_root_with_children_propagates_the_risk(bbw):
    """An OR root aggregates its children and ignores its own attack potential,
    so a factor edit on its only child moves the root band, and with it the
    risk."""
    root = node("AT-BRK-01-ROOT", "OR", [leaf(bbw, "AT-BRK-01-B3")],
                attack_potential=copy.deepcopy(leaf(bbw, "x")["attack_potential"]))
    tara = with_tree(bbw, root)
    run(bbw, tara)
    ctx = make_context(tara, bbw.item)
    (site,) = [s for s in enumerate_sites(tara, [TS], ["C3"])
               if s.object_id == "AT-BRK-01-B3"
               and s.field == "attack_potential.equipment.score"]
    risk = set()
    for seed in range(40):
        r = apply(ctx, site, seed)
        assert check_case(tara, r.mutant, bbw.item, [r.defect], set(r.expected),
                          bbw.spec_text) == []
        risk.add(r.defect.effect.risk_changed)
    assert True in risk


def test_missing_scores_give_a_skip(bbw):
    b3 = leaf(bbw, "AT-BRK-01-B3")
    b3["attack_potential"]["total_score"] = None
    mid = node("AT-BRK-01-M1", "OR", [b3], score=None)
    tara = with_tree(bbw, node("AT-BRK-01-ROOT", "OR", [mid, leaf(bbw, "AT-BRK-01-B4")]))
    ctx = make_context(tara, bbw.item)
    results = {(s.object_id, s.field): apply(ctx, s, SEED)
               for s in enumerate_sites(tara, [TS], ["C3", "C4"])}
    for key in (("AT-BRK-01-B3", TOTAL),
                ("AT-BRK-01-B3", "attack_potential.feasibility_rating"),
                ("AT-BRK-01-M1", BAND)):
        assert isinstance(results[key], Skip), key
