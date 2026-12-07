"""A6a: operators C2, C5 and C6, their sites and their validator rules."""

import copy
from collections import Counter
from pathlib import Path

import pytest

import tara_verification.injection.triple as triple_mod
from tara_verification.contract import Base, Label, check_label
from tara_verification.injection.__main__ import generate
from tara_verification.injection.config import load_config
from tara_verification.injection.operators import Candidate, Skip, apply, make_context
from tara_verification.injection.sites import IMPACTS, OVERALL, PATH, enumerate_sites
from tara_verification.injection.validate import Violation, changed_pointers, check_case, violations
from tara_verification.review.rules.case import Case as ReviewCase
from tara_verification.review.rules.engine import review
from tara_verification.selfcheck import matches

OPS = ["C2", "C5", "C6"]
SEED = 295
SUM = "traceability_and_risk_summary"
V1 = Path(__file__).resolve().parents[1] / "configs" / "dataset-v1.json"


def all_scenarios(inputs):
    return [s["threat_scenario_id"] for s in inputs.tara["threat_scenarios_and_attack_trees"]]


@pytest.fixture(scope="module")
def results(baseline):
    """(system, result) of every C2, C5 and C6 site of every scenario."""
    out = []
    for system, inputs in baseline.items():
        ctx = make_context(inputs.tara, inputs.item)
        for site in enumerate_sites(inputs.tara, all_scenarios(inputs), OPS):
            out.append((system, apply(ctx, site, SEED)))
    return out


def scenario(inputs, ts):
    (s,) = [s for s in inputs.tara["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == ts]
    return s


def row(tara, ts):
    (r,) = [r for r in tara[SUM] if r["threat_scenario_id"] == ts]
    return r


def new_violations(inputs, mutant):
    return violations(mutant, inputs.item) - violations(inputs.tara, inputs.item)


# --- validator rules --------------------------------------------------------

def test_rule_scope_path(bbw):
    m = copy.deepcopy(bbw.tara)
    s = [x for x in m["threat_scenarios_and_attack_trees"]
         if x["threat_scenario_id"] == "TS-BRK-01"][0]
    s["attack_tree"][PATH] = ["AT-BRK-01-ROOT", "AT-BRK-02-B2"]
    assert new_violations(bbw, m) == {Violation("R-SCOPE", "AT-BRK-01-ROOT", PATH)}


def test_rule_scope_treatment_decision(bbw):
    m = copy.deepcopy(bbw.tara)
    row(m, "TS-BRK-03")["treatment_decision"] = "Reduce (CG-BRK-01 / CSR-BRK-03.1)"
    assert new_violations(bbw, m) == {
        Violation("R-SCOPE", "TS-BRK-03", f"{SUM}.treatment_decision")}


def test_rule_scope_reads_whole_ids(bbw):
    # CSR-BRK-03.1 is TS-BRK-03's own; a longer ID with that prefix is not.
    m = copy.deepcopy(bbw.tara)
    row(m, "TS-BRK-03")["treatment_decision"] = "Reduce (CG-BRK-03 / CSR-BRK-03.10)"
    assert new_violations(bbw, m) == {
        Violation("R-SCOPE", "TS-BRK-03", f"{SUM}.treatment_decision")}


def test_rule_path_higher_branch(bbw):
    m = copy.deepcopy(bbw.tara)
    tree = [x for x in m["threat_scenarios_and_attack_trees"]
            if x["threat_scenario_id"] == "TS-BRK-03"][0]["attack_tree"]
    tree[PATH] = ["AT-BRK-03-ROOT", "AT-BRK-03-B1"]  # 11, the lowest child is B2 with 10
    assert new_violations(bbw, m) == {Violation("R-PATH", "AT-BRK-03-ROOT", PATH)}


def test_rule_path_unscored_tree_has_no_critical_path(bbw, baseline):
    m = copy.deepcopy(bbw.tara)
    tree = [x for x in m["threat_scenarios_and_attack_trees"]
            if x["threat_scenario_id"] == "TS-BRK-04"][0]["attack_tree"]
    assert tree[PATH] == []
    tree[PATH] = ["AT-BRK-04-ROOT", "AT-BRK-04-B1"]
    assert new_violations(bbw, m) == {Violation("R-PATH", "AT-BRK-04-ROOT", PATH)}


def test_rule_path_unscored_step(baseline):
    ota = baseline["ota-adas"]
    m = copy.deepcopy(ota.tara)
    tree = [x for x in m["threat_scenarios_and_attack_trees"]
            if x["threat_scenario_id"] == "TS-OTA-03"][0]["attack_tree"]
    tree[PATH] = ["AT-OTA-03-ROOT", "AT-OTA-03-B2"]
    assert new_violations(ota, m) == {Violation("R-PATH", "AT-OTA-03-ROOT", PATH)}


def test_rule_path_and_gate_is_undecidable(bbw):
    m = copy.deepcopy(bbw.tara)
    tree = [x for x in m["threat_scenarios_and_attack_trees"]
            if x["threat_scenario_id"] == "TS-BRK-03"][0]["attack_tree"]
    tree["gate"] = "AND"
    tree[PATH] = ["AT-BRK-03-ROOT", "AT-BRK-03-B1"]
    assert not {v for v in new_violations(bbw, m) if v.rule == "R-PATH"}


def test_rule_sfop(bbw):
    m = copy.deepcopy(bbw.tara)
    field = f"{IMPACTS}.Financial.rating"
    s = [x for x in m["threat_scenarios_and_attack_trees"]
         if x["threat_scenario_id"] == "TS-BRK-01"][0]
    s["associated_damage_scenario"]["impact_ratings"]["Financial"]["rating"] = "Moderate"
    assert new_violations(bbw, m) == {Violation("R-SFOP", "TS-BRK-01", field)}


def test_rule_sfop_needs_a_known_damage_scenario(bbw):
    m = copy.deepcopy(bbw.tara)
    s = [x for x in m["threat_scenarios_and_attack_trees"]
         if x["threat_scenario_id"] == "TS-BRK-01"][0]
    s["associated_damage_scenario"]["damage_id"] = "DS-BRK-09"
    s["associated_damage_scenario"]["impact_ratings"]["Financial"]["rating"] = "Moderate"
    assert not {v for v in new_violations(bbw, m) if v.rule == "R-SFOP"}


# --- sites ------------------------------------------------------------------

def test_site_counts(baseline):
    counts = {system: Counter(s.operator for s in
                              enumerate_sites(i.tara, all_scenarios(i), OPS))
              for system, i in baseline.items()}
    # C2: path entries below the root (BRK-01..03, OTA-03) and every decision.
    # C5: non-null summary values and the path of every tree with children.
    # C6: four impact ratings per scenario.
    assert counts == {"bbw": {"C2": 7, "C5": 13, "C6": 16},
                      "ota-adas": {"C2": 4, "C5": 8, "C6": 12}}


def test_c2_never_edits_the_root_of_a_path(baseline):
    for inputs in baseline.values():
        for site in enumerate_sites(inputs.tara, all_scenarios(inputs), ["C2"]):
            assert site.pointer[-1] != 0


def test_null_summary_values_are_not_c5_sites(bbw):
    fields = {s.field for s in enumerate_sites(bbw.tara, ["TS-BRK-04"], ["C5"])}
    assert fields == {f"{SUM}.inherent_impact", PATH}  # feasibility and risk are null


# --- operators --------------------------------------------------------------

def test_every_candidate_passes_validation(baseline, results):
    for system, r in results:
        if isinstance(r, Candidate):
            i = baseline[system]
            assert check_case(i.tara, r.mutant, i.item, [r.defect], set(r.expected),
                              i.spec_text) == [], r.site


def test_counts(results):
    made = Counter((system, r.site.operator, type(r).__name__) for system, r in results)
    assert made == {
        ("bbw", "C2", "Candidate"): 7, ("bbw", "C5", "Candidate"): 11,
        ("bbw", "C5", "Skip"): 2, ("bbw", "C6", "Candidate"): 16,
        ("ota-adas", "C2", "Candidate"): 4, ("ota-adas", "C5", "Candidate"): 8,
        ("ota-adas", "C6", "Candidate"): 11, ("ota-adas", "C6", "Skip"): 1,
    }


def test_skip_reasons(results):
    reasons = {(r.site.scenario_id, r.site.field): r.reason
               for _, r in results if isinstance(r, Skip)}
    assert reasons == {
        # One child only: the only path is the lowest one.
        ("TS-BRK-01", PATH): "every root-to-leaf path is a lowest path",
        ("TS-BRK-02", PATH): "every root-to-leaf path is a lowest path",
        # Privacy is the only Major rating, so any change moves the overall impact.
        ("TS-OTA-03", f"{IMPACTS}.Privacy.rating"):
            "every other rating would change the overall impact",
    }


def test_labels_are_well_formed(results):
    for system, r in results:
        if isinstance(r, Candidate):
            label = Label("c-000000", Base(system, "05c511e", "0" * 64, "1" * 64), "dev",
                          "single", SEED, (r.defect,))
            assert check_label(label) == [], r.site


def test_c2_uses_another_scenarios_object(baseline, results):
    for system, r in results:
        if not isinstance(r, Candidate) or r.site.operator != "C2":
            continue
        s = scenario(baseline[system], r.site.scenario_id)
        treatment = s["proposed_risk_treatment"]
        own = {n for n in _node_ids(s["attack_tree"])}
        own |= {g["goal_id"] for g in treatment["cybersecurity_goals"]}
        own |= {x["requirement_id"] for x in treatment["cybersecurity_requirements"]}
        (edit,) = r.defect.edits
        new_id = r.defect.evidence[1].object_id
        assert new_id not in own and new_id in str(edit.after)
        assert r.expected == {Violation("R-SCOPE", r.site.object_id, r.site.field)}


def test_c2_prefers_the_same_suffix(baseline, results):
    # AT-OTA-03-B1 -> AT-OTA-0x-B1 when another tree has a B1 node.
    checked = 0
    for system, r in results:
        if not (isinstance(r, Candidate) and r.site.operator == "C2" and r.site.field == PATH):
            continue
        (e,) = r.defect.edits
        suffix = e.before.rsplit("-", 1)[1]
        others = {n for s in baseline[system].tara["threat_scenarios_and_attack_trees"]
                  if s["threat_scenario_id"] != r.site.scenario_id
                  for n in _node_ids(s["attack_tree"])}
        if any(n.endswith(f"-{suffix}") for n in others):
            assert e.after.endswith(f"-{suffix}"), r.site
            checked += 1
    assert checked >= 3


def test_c5_path_declares_only_changed_entries(baseline, results):
    for system, r in results:
        if isinstance(r, Candidate) and r.site.operator == "C5" and r.site.field == PATH:
            i = baseline[system]
            assert changed_pointers(i.tara, r.mutant) == {e.path for e in r.defect.edits}
            assert r.expected == {Violation("R-PATH", r.site.object_id, PATH)}


def test_c5_paths(results):
    paths = {r.site.scenario_id: r.defect.edits for _, r in results
             if isinstance(r, Candidate) and r.site.operator == "C5" and r.site.field == PATH}
    assert set(paths) == {"TS-BRK-03", "TS-BRK-04", "TS-OTA-01", "TS-OTA-02", "TS-OTA-03"}
    (e,) = paths["TS-BRK-03"]
    assert (e.before, e.after) == ("AT-BRK-03-B2", "AT-BRK-03-B1")
    (e,) = paths["TS-BRK-04"]
    assert e.before == [] and e.after[0] == "AT-BRK-04-ROOT"


def test_c5_summary(results):
    for _, r in results:
        if isinstance(r, Candidate) and r.site.operator == "C5" and r.site.field != PATH:
            assert r.expected == {Violation("R-SUMMARY", r.site.scenario_id, r.site.field)}
            assert r.defect.effect.band_changed == r.site.field.endswith("inherent_feasibility")
            assert not r.defect.effect.risk_changed


def test_c5_feasibility_keeps_the_score(results):
    (r,) = [r for _, r in results if isinstance(r, Candidate)
            and r.site.scenario_id == "TS-BRK-01" and r.site.field.endswith("feasibility")]
    (e,) = r.defect.edits
    assert e.before.endswith("(Min Attack Potential = 15)")
    assert e.after.endswith("(Min Attack Potential = 15)") and e.after != e.before


def test_c6_keeps_the_overall_impact(baseline, results):
    for system, r in results:
        if isinstance(r, Candidate) and r.site.operator == "C6":
            i = baseline[system]
            before = scenario(i, r.site.scenario_id)["associated_damage_scenario"]
            after = [x for x in r.mutant["threat_scenarios_and_attack_trees"]
                     if x["threat_scenario_id"] == r.site.scenario_id][0][
                "associated_damage_scenario"]
            assert after["impact_ratings"][OVERALL] == before["impact_ratings"][OVERALL]
            assert r.expected == {Violation("R-SFOP", r.site.scenario_id, r.site.field)}
            assert r.defect.evidence[1].document == "item_definition"


def test_same_seed_same_result(baseline):
    i = baseline["bbw"]
    ctx = make_context(i.tara, i.item)
    sites = enumerate_sites(i.tara, all_scenarios(i), OPS)
    first = [apply(ctx, s, SEED) for s in sites]
    again = [apply(ctx, s, SEED) for s in sites]
    assert [getattr(r, "defect", r) for r in first] == [getattr(r, "defect", r) for r in again]


def test_rule_reviewer_finds_every_case_without_false_positives(baseline, results):
    for system, r in results:
        if not isinstance(r, Candidate):
            continue
        i = baseline[system]
        findings = review(ReviewCase("c-x", r.mutant, i.item, i.spec_text))
        assert any(matches(f, r.defect) for f in findings), r.site
        assert all(matches(f, r.defect) for f in findings), r.site


# --- dataset ----------------------------------------------------------------

def test_v1_uses_c6_in_test_only():
    plans = {(p.split, p.system): p.operators for p in load_config(V1).plans}
    for (split, _), ops in plans.items():
        assert ("C6" in ops) == (split == "test")
        assert {"C2", "C5"} <= set(ops)


def test_triples_never_pair_two_edits_of_one_path(baseline):
    g = generate(baseline["bbw"], ["TS-BRK-03", "TS-BRK-02"], ["C2", "C5"], SEED, "test")
    on_path = [c for c in g.cases if c.candidate is not None
               and c.candidate.site.field == PATH and c.candidate.site.scenario_id == "TS-BRK-03"]
    ops = {c.candidate.site.operator for c in on_path}
    assert ops == {"C2", "C5"}
    other = [c for c in g.cases if c.candidate is not None
             and c.candidate.site.scenario_id == "TS-BRK-02"][0]
    assert not triple_mod._compatible([*on_path[:2], other])


def _node_ids(node):
    yield node["node_id"]
    for c in node.get("children") or []:
        yield from _node_ids(c)


# --- interaction with C3 and triples --------------------------------------

def test_c3_total_expects_r_path_when_the_lowest_child_changes(bbw):
    from tara_verification.injection.operators.c3 import _path_after
    tree = scenario(bbw, "TS-BRK-03")["attack_tree"]  # B1 11, B2 10, path via B2
    assert _path_after(tree, "AT-BRK-03-B2", 9) is None
    assert _path_after(tree, "AT-BRK-03-B2", 11) is None  # a tie: B2 is still lowest
    assert _path_after(tree, "AT-BRK-03-B2", 12) is False
    assert _path_after(tree, "AT-BRK-03-B1", 9) is False
    assert tree["children"][1]["attack_potential"]["total_score"] == 10  # baseline untouched


def test_c3_total_on_the_critical_branch_is_accepted(bbw):
    ctx = make_context(bbw.tara, bbw.item)
    found = 0
    for seed in range(40):
        for site in enumerate_sites(bbw.tara, ["TS-BRK-03"], ["C3"]):
            if site.field != "attack_potential.total_score":
                continue
            r = apply(ctx, site, seed)
            assert check_case(bbw.tara, r.mutant, bbw.item, [r.defect], set(r.expected),
                              bbw.spec_text) == [], (seed, site)
            found += Violation("R-PATH", "AT-BRK-03-ROOT", PATH) in r.expected
    assert found  # some seed moves the lowest child


def test_c5_path_counts_as_a_score_chain_defect(baseline):
    g = generate(baseline["bbw"], ["TS-BRK-03", "TS-BRK-02"], ["C3", "C5"], SEED, "test")
    singles = [c for c in g.cases if c.candidate is not None]
    path = [c for c in singles if c.candidate.site.field == PATH][0]
    c3 = [c for c in singles if c.candidate.site.operator == "C3"
          and c.candidate.site.scenario_id == "TS-BRK-03"
          and c.candidate.site.object_id != path.candidate.site.object_id][0]
    other = [c for c in singles if c.candidate.site.scenario_id == "TS-BRK-02"
             and c.candidate.site.operator == "C5"][0]
    assert triple_mod._score_chain(path) and not triple_mod._score_chain(other)
    assert not triple_mod._compatible([path, c3, other])
