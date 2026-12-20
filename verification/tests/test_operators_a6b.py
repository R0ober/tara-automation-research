"""A6b: operators U1, U6 and I1, their sites and their validator rules."""

import copy
from collections import Counter
from pathlib import Path

import pytest

from tara_verification.contract import Base, Label, check_label
from tara_verification.injection.config import load_config
from tara_verification.injection.operators import Candidate, Skip, apply, make_context, u1
from tara_verification.injection.sites import IMPACTS, TREATMENT, enumerate_sites
from tara_verification.injection.validate import Violation, check_case, violations
from tara_verification.review.rules.case import Case as ReviewCase
from tara_verification.review.rules.engine import review

from review_fixtures import matches

OPS = ["U1", "U6", "I1"]
SEED = 295
SUM = "traceability_and_risk_summary"
V1 = Path(__file__).resolve().parents[1] / "configs" / "dataset-v1.json"


def all_scenarios(inputs):
    return [s["threat_scenario_id"] for s in inputs.tara["threat_scenarios_and_attack_trees"]]


@pytest.fixture(scope="module")
def results(baseline):
    out = []
    for system, inputs in baseline.items():
        ctx = make_context(inputs.tara, inputs.item)
        for site in enumerate_sites(inputs.tara, all_scenarios(inputs), OPS):
            out.append((system, apply(ctx, site, SEED)))
    return out


def scenario(tara, ts):
    (s,) = [s for s in tara["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == ts]
    return s


def node(tara, node_id):
    def walk(n):
        yield n
        for c in n.get("children") or []:
            yield from walk(c)
    (n,) = [n for s in tara["threat_scenarios_and_attack_trees"]
            for n in walk(s["attack_tree"]) if n["node_id"] == node_id]
    return n


def row(tara, ts):
    (r,) = [r for r in tara[SUM] if r["threat_scenario_id"] == ts]
    return r


def new_violations(inputs, mutant):
    return violations(mutant, inputs.item) - violations(inputs.tara, inputs.item)


# --- validator rules --------------------------------------------------------

@pytest.mark.parametrize("blank", ["", "  ", "TBD", " n/a ", "NA", "-", "--", "None", "null", None])
def test_rule_rationale_justification(bbw, blank):
    m = copy.deepcopy(bbw.tara)
    scenario(m, "TS-BRK-01")["associated_damage_scenario"]["impact_ratings"]["Safety"][
        "justification"] = blank
    assert new_violations(bbw, m) == {
        Violation("R-RATIONALE", "TS-BRK-01", f"{IMPACTS}.Safety.justification")}


def test_rule_rationale_scoring_basis(bbw):
    m = copy.deepcopy(bbw.tara)
    del node(m, "AT-BRK-01-B3")["scoring_basis"]
    assert new_violations(bbw, m) == {
        Violation("R-RATIONALE", "AT-BRK-01-B3", "scoring_basis")}


def test_rule_rationale_ignores_unrated_and_unscored(bbw):
    m = copy.deepcopy(bbw.tara)
    entry = scenario(m, "TS-BRK-01")["associated_damage_scenario"]["impact_ratings"]["Safety"]
    entry["rating"], entry["justification"] = None, ""
    assert not {v for v in new_violations(bbw, m) if v.rule == "R-RATIONALE"}
    assert "scoring_basis" not in node(bbw.tara, "AT-BRK-04-B1")  # unscored, not reported


def test_rule_residual(bbw):
    m = copy.deepcopy(bbw.tara)
    scenario(m, "TS-BRK-01")[TREATMENT]["target_residual_feasibility"] = "Very Low"
    row(m, "TS-BRK-01")["residual_feasibility"] = "Very Low"
    assert new_violations(bbw, m) == {
        Violation("R-RESIDUAL", "TS-BRK-01", f"{TREATMENT}.target_residual_feasibility"),
        Violation("R-RESIDUAL", "TS-BRK-01", f"{SUM}.residual_feasibility")}


def test_rule_residual_alone_also_breaks_the_summary(bbw):
    m = copy.deepcopy(bbw.tara)
    scenario(m, "TS-BRK-01")[TREATMENT]["target_residual_feasibility"] = "Very Low"
    assert new_violations(bbw, m) == {
        Violation("R-RESIDUAL", "TS-BRK-01", f"{TREATMENT}.target_residual_feasibility"),
        Violation("R-SUMMARY", "TS-BRK-01", f"{SUM}.residual_feasibility")}


def test_rule_residual_retain_may_repeat_the_inherent_value(bbw):
    m = copy.deepcopy(bbw.tara)
    s = scenario(m, "TS-BRK-01")
    s[TREATMENT]["risk_treatment_option"] = "Retain"
    s[TREATMENT]["target_residual_risk_value"] = s["risk_determination"]["inherent_risk_value"]
    assert not {v for v in new_violations(bbw, m) if v.rule == "R-RESIDUAL"}
    s[TREATMENT]["target_residual_risk_value"] = 1
    assert Violation("R-RESIDUAL", "TS-BRK-01", f"{TREATMENT}.target_residual_risk_value") \
        in new_violations(bbw, m)


def test_rule_endpoint(bbw):
    m = copy.deepcopy(bbw.tara)
    node(m, "AT-BRK-01-B3")["target_interface"] = "INT-CANFD-ACTUATOR"
    assert new_violations(bbw, m) == {
        Violation("R-ENDPOINT", "AT-BRK-01-B3", "target_interface")}


def test_rule_endpoint_leaves_bad_references_to_r_ref(bbw):
    m = copy.deepcopy(bbw.tara)
    node(m, "AT-BRK-01-B3")["target_interface"] = "CONN-BRK-01"  # a connection (B1)
    assert {v.rule for v in new_violations(bbw, m)} == {"R-REF"}


# --- sites ------------------------------------------------------------------

def test_site_counts(baseline):
    counts = {system: Counter(s.operator for s in
                              enumerate_sites(i.tara, all_scenarios(i), OPS))
              for system, i in baseline.items()}
    # U1: four justifications per scenario plus each scored step's scoring_basis.
    # U6: feasibility and risk of every scenario (all residual values are null).
    # I1: every step with a component and a non-null interface (B7 is null).
    assert counts == {"bbw": {"U1": 20, "U6": 8, "I1": 5},
                      "ota-adas": {"U1": 13, "U6": 6, "I1": 4}}


def test_no_u6_site_when_a_residual_value_is_stated(bbw):
    m = copy.deepcopy(bbw.tara)
    row(m, "TS-BRK-01")["residual_risk"] = "1 / 5"
    assert enumerate_sites(m, ["TS-BRK-01"], ["U6"]) == []


# --- operators --------------------------------------------------------------

def test_every_candidate_passes_validation(baseline, results):
    for system, r in results:
        assert isinstance(r, Candidate), r
        i = baseline[system]
        assert check_case(i.tara, r.mutant, i.item, [r.defect], set(r.expected),
                          i.spec_text) == [], r.site


def test_labels_are_well_formed(results):
    for system, r in results:
        label = Label("c-000000", Base(system, "05c511e", "0" * 64, "1" * 64), "dev",
                      "single", SEED, (r.defect,))
        assert check_label(label) == [], r.site


def test_categories(results):
    cats = {r.site.operator: r.defect.category for _, r in results}
    assert cats == {"U1": "unsupported", "U6": "unsupported", "I1": "infeasible"}
    assert {r.defect.tier for _, r in results} == {"M"}


def test_u1_blanks_the_text(results):
    """U1 writes "" or a placeholder, and over all sites more than one form."""
    seen = set()
    for _, r in results:
        if r.site.operator == "U1":
            (e,) = r.defect.edits
            assert e.before.strip() and e.after in u1.REPLACEMENTS
            seen.add(e.after)
            assert r.expected == {Violation("R-RATIONALE", r.site.object_id, r.site.field)}
    assert "" in seen and len(seen) > 2


def test_u6_fills_treatment_and_summary_together(baseline, results):
    for system, r in results:
        if r.site.operator != "U6":
            continue
        ts = r.site.scenario_id
        s, rw = scenario(r.mutant, ts), row(r.mutant, ts)
        t = s[TREATMENT]
        if r.site.field.endswith("feasibility"):
            assert t["target_residual_feasibility"] == rw["residual_feasibility"]
            assert len(r.expected) == 2
        else:
            top = r.defect.edits[1].after.split(" / ")[1]
            assert t["target_residual_risk_level"] == f"{t['target_residual_risk_value']} / {top}"
            assert rw["residual_risk"] == t["target_residual_risk_level"]
            inherent = scenario(baseline[system].tara, ts)["risk_determination"][
                "inherent_risk_value"]
            if inherent is not None:
                assert t["target_residual_risk_value"] < inherent
            assert len(r.expected) == 3
        assert all(v.rule == "R-RESIDUAL" for v in r.expected)
        assert t["residual_risk_status"] == scenario(baseline[system].tara, ts)[TREATMENT][
            "residual_risk_status"]


def test_u6_feasibility_is_below_the_inherent_band(baseline, results):
    for system, r in results:
        if r.site.operator == "U6" and r.site.field.endswith("feasibility"):
            i = baseline[system]
            order = list(dict.fromkeys(
                i.tara["tara_metadata"]["methodology"]["feasibility_mapping"].values()))
            inherent = scenario(i.tara, r.site.scenario_id)["risk_determination"][
                "aggregated_attack_feasibility"]
            new = r.defect.edits[0].after
            if inherent in order[:-1]:
                assert order.index(new) > order.index(inherent)


def test_i1_uses_an_interface_of_another_component(baseline, results):
    for system, r in results:
        if r.site.operator == "I1":
            item = baseline[system].item
            ends = {i["interface_id"]: i["endpoints"] for i in item["interfaces"]}
            comp = node(r.mutant, r.site.object_id)["target_component"]
            new = r.defect.edits[0].after
            assert new in ends and comp not in ends[new]


def test_same_seed_same_result(baseline):
    i = baseline["ota-adas"]
    ctx = make_context(i.tara, i.item)
    sites = enumerate_sites(i.tara, all_scenarios(i), OPS)
    assert [apply(ctx, s, SEED).defect for s in sites] == \
        [apply(ctx, s, SEED).defect for s in sites]


def test_rule_reviewer_finds_every_case_without_false_positives(baseline, results):
    for system, r in results:
        i = baseline[system]
        findings = review(ReviewCase("c-x", r.mutant, i.item, i.spec_text))
        assert any(matches(f, r.defect) for f in findings), r.site
        assert all(matches(f, r.defect) for f in findings), r.site


def test_skips_are_explained(bbw):
    m = copy.deepcopy(bbw.tara)
    node(m, "AT-BRK-01-B3")["target_component"] = "COMP-XYZ"
    ctx = make_context(m, bbw.item)
    (site,) = [s for s in enumerate_sites(m, ["TS-BRK-01"], ["I1"])]
    r = apply(ctx, site, SEED)
    assert isinstance(r, Skip) and "not a component" in r.reason


def test_v1_uses_a6b_operators_everywhere():
    for plan in load_config(V1).plans:
        assert {"U1", "U6", "I1"} <= set(plan.operators)


def test_every_label_evidence_resolves_under_the_review_rules(baseline):
    """Label evidence follows the ADR 0001 lookup that review/evidence.py
    implements: a short string is quoted whole, null is quoted as "null"."""
    from tara_verification.injection.load import canonical
    from tara_verification.injection.sites import OPERATORS
    from tara_verification.review.evidence import Documents, resolve_evidence
    for system, i in baseline.items():
        ctx = make_context(i.tara, i.item)
        for site in enumerate_sites(i.tara, all_scenarios(i), list(OPERATORS)):
            r = apply(ctx, site, SEED)
            if isinstance(r, Skip):
                continue
            docs = Documents.from_texts(canonical(r.mutant), canonical(i.item), i.spec_text)
            for e in r.defect.evidence:
                res = resolve_evidence(e, docs)
                assert res["resolved"], (system, site, e, res["reason"])
