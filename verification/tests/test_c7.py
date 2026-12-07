"""B4: C7, a propagated factor label whose scoring_basis keeps the old words."""

import json
from collections import Counter
from pathlib import Path

import pytest

from tara_verification.injection.config import load_config
from tara_verification.injection.index import iter_nodes
from tara_verification.injection.__main__ import run_config
from tara_verification.injection.load import canonical
from tara_verification.injection.operators import Candidate, Skip, apply, make_context
from tara_verification.injection.sites import enumerate_sites
from tara_verification.injection.stated import STATED
from tara_verification.injection.validate import check_case, violations
from tara_verification.review.evidence import Documents, resolve_evidence
from tara_verification.review.rules.case import Case as ReviewCase
from tara_verification.review.rules.engine import review

SEED = 295
V1 = Path(__file__).resolve().parents[1] / "configs" / "dataset-v1.json"


def all_scenarios(inputs):
    return [s["threat_scenario_id"] for s in inputs.tara["threat_scenarios_and_attack_trees"]]


@pytest.fixture(scope="module")
def results(baseline):
    out = []
    for system, i in baseline.items():
        ctx = make_context(i.tara, i.item)
        for site in enumerate_sites(i.tara, all_scenarios(i), ["C7"]):
            out.append((system, apply(ctx, site, SEED)))
    return out


def node(tara, node_id):
    (n,) = [n for s in tara["threat_scenarios_and_attack_trees"]
            for n in iter_nodes(s["attack_tree"]) if n["node_id"] == node_id]
    return n


def test_stated_phrases_occur_once(baseline):
    for i in baseline.values():
        ids = {n["node_id"] for s in i.tara["threat_scenarios_and_attack_trees"]
               for n in iter_nodes(s["attack_tree"])}
        for node_id, factors in STATED.items():
            if node_id in ids:
                for phrase in factors.values():
                    assert node(i.tara, node_id)["scoring_basis"].count(phrase) == 1


def test_site_counts(baseline):
    counts = {system: Counter(s.object_id for s in enumerate_sites(
        i.tara, all_scenarios(i), ["C7"])) for system, i in baseline.items()}
    assert counts == {"bbw": {"AT-BRK-01-B3": 5, "AT-BRK-03-B1": 1},
                      "ota-adas": {"AT-OTA-03-B1": 5}}


def test_every_candidate_is_an_l_defect_with_no_m_violation(baseline, results):
    for system, r in results:
        assert isinstance(r, Candidate), r
        i = baseline[system]
        d = r.defect
        assert (d.category, d.tier, d.policy, d.operator) == \
            ("contradiction", "L", "propagated", "C7")
        assert r.expected == frozenset()
        assert violations(r.mutant, i.item) == violations(i.tara, i.item)
        assert check_case(i.tara, r.mutant, i.item, [d], set(), i.spec_text) == []


def test_only_the_label_and_computed_values_change(baseline, results):
    for system, r in results:
        i = baseline[system]
        before, after = node(i.tara, r.site.object_id), node(r.mutant, r.site.object_id)
        assert after["scoring_basis"] == before["scoring_basis"]
        factor = r.site.field.split(".")[1]
        assert after["attack_potential"][factor]["label"] != \
            before["attack_potential"][factor]["label"]
        assert not any(e.path.endswith(("scoring_basis", "justification"))
                       for e in r.defect.edits)


def test_evidence_resolves(baseline, results):
    for system, r in results:
        i = baseline[system]
        docs = Documents.from_texts(canonical(r.mutant), canonical(i.item), i.spec_text)
        for e in r.defect.evidence:
            assert resolve_evidence(e, docs)["resolved"], (r.site, e)


def test_the_risk_rationale_follows_the_tree_score(baseline, results):
    """The rationale states the tree score: it is rewritten, so the
    scoring_basis is the only contradiction and the only accepted location."""
    rewritten = 0
    for system, r in results:
        i = baseline[system]
        (old,) = [s for s in i.tara["threat_scenarios_and_attack_trees"]
                  if s["threat_scenario_id"] == r.site.scenario_id]
        (new,) = [s for s in r.mutant["threat_scenarios_and_attack_trees"]
                  if s["threat_scenario_id"] == r.site.scenario_id]
        o, n = old["risk_determination"], new["risk_determination"]
        assert [loc.field for loc in r.defect.accepted_locations] == ["scoring_basis"]
        if o["minimum_attack_potential_score"] != n["minimum_attack_potential_score"]:
            rewritten += 1
            text = n["risk_determination_rationale"]
            assert text != o["risk_determination_rationale"]
            assert str(n["minimum_attack_potential_score"]) in text
            assert f"{n['aggregated_attack_feasibility']} feasibility" in text
            assert f"{o['minimum_attack_potential_score']} " not in text.replace(
                f"risk {o['inherent_risk_value']} ", "")  # old score gone
        else:
            assert n["risk_determination_rationale"] == o["risk_determination_rationale"]
        assert r.defect.effect.risk_changed == (o["inherent_risk_value"]
                                                != n["inherent_risk_value"])
    assert rewritten > 0


def test_same_seed_same_result(baseline):
    i = baseline["bbw"]
    ctx = make_context(i.tara, i.item)
    sites = enumerate_sites(i.tara, all_scenarios(i), ["C7"])
    assert [apply(ctx, s, SEED).defect for s in sites] == \
        [apply(ctx, s, SEED).defect for s in sites]


def test_a_basis_without_the_phrase_is_skipped(bbw):
    import copy
    t = copy.deepcopy(bbw.tara)
    node(t, "AT-BRK-01-B3")["scoring_basis"] = "Engineering judgement."
    assert enumerate_sites(t, ["TS-BRK-01"], ["C7"]) == []


def test_the_rule_reviewer_cannot_see_c7(baseline, results):
    """L tier: no structural rule fires, so the rule reviewer reports the
    same findings as on the baseline."""
    for system, r in results:
        i = baseline[system]
        assert review(ReviewCase("c-x", r.mutant, i.item, i.spec_text)) == \
            review(ReviewCase("c-y", i.tara, i.item, i.spec_text))


def test_v1_holds_c7_but_never_in_a_triple(tmp_path, repo):
    m = run_config(repo=repo, config=load_config(V1), out=tmp_path / "ds")
    assert all(m["samples"][split]["by_operator"]["C7"] > 0 for split in ("dev", "test"))
    for f in (tmp_path / "ds" / "labels").glob("*.json"):
        label = json.loads(f.read_text())
        if label["case_type"] == "triple":
            assert all(d["tier"] == "M" for d in label["defects"])


def test_no_template_means_skip(baseline, monkeypatch):
    from tara_verification.injection import stated
    monkeypatch.setattr(stated, "RATIONALE", {})
    i = baseline["bbw"]
    ctx = make_context(i.tara, i.item)
    (site,) = [s for s in enumerate_sites(i.tara, ["TS-BRK-01"], ["C7"])
               if s.field.endswith("equipment.label")]
    r = apply(ctx, site, SEED)
    assert isinstance(r, Skip) and "no template" in r.reason


def test_no_propagatable_label_means_skip(baseline, monkeypatch):
    from tara_verification.injection import propagate

    def refuse(tara, changes):
        raise propagate.PropagationError("no")
    monkeypatch.setattr(propagate, "propagate", refuse)
    i = baseline["bbw"]
    ctx = make_context(i.tara, i.item)
    site = enumerate_sites(i.tara, ["TS-BRK-01"], ["C7"])[0]
    r = apply(ctx, site, SEED)
    assert isinstance(r, Skip) and "propagated" in r.reason


def test_c7_near_duplicates_are_per_step(baseline, results):
    from tara_verification.injection.sample import near_key
    from tara_verification.injection.write import Case
    keys = {near_key(system, Case("c-x", "", r)) for system, r in results}
    assert len(keys) == len({(system, r.site.object_id) for system, r in results})


def test_propagate_imports_first():
    import subprocess
    import sys
    code = ("import tara_verification.injection.propagate as p; "
            "import tara_verification.injection.operators.c7")
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
