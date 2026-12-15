"""B3: benign cases, a consistent re-estimation of one attack step."""

import json
from pathlib import Path

import pytest

from tara_verification.contract import Base, Edit, Label, check_label
from tara_verification.injection import benign as benign_module
from tara_verification.injection.benign import PHRASES, benign_cases, pick
from tara_verification.injection.config import load_config
from tara_verification.injection.__main__ import run_config
from tara_verification.injection.index import iter_nodes
from tara_verification.injection.validate import check_case, violations
from tara_verification.review.rules.case import Case as ReviewCase
from tara_verification.review.rules.engine import review

V1 = Path(__file__).resolve().parents[1] / "configs" / "dataset-v1.json"


def all_scenarios(inputs):
    return [s["threat_scenario_id"] for s in inputs.tara["threat_scenarios_and_attack_trees"]]


@pytest.fixture(scope="module")
def results(baseline):
    return {system: benign_cases(i, all_scenarios(i)) for system, i in baseline.items()}


def node(tara, node_id):
    (n,) = [n for s in tara["threat_scenarios_and_attack_trees"]
            for n in iter_nodes(s["attack_tree"]) if n["node_id"] == node_id]
    return n


def test_phrase_table_matches_the_baseline(baseline):
    """Each listed factor's current label is stated exactly once."""
    for i in baseline.values():
        ids = {n["node_id"] for s in i.tara["threat_scenarios_and_attack_trees"]
               for n in iter_nodes(s["attack_tree"])}
        for node_id, factors in PHRASES.items():
            if node_id not in ids:
                continue
            n = node(i.tara, node_id)
            for f, phrases in factors.items():
                assert set(phrases) <= set(
                    i.tara["tara_metadata"]["methodology"]["attack_potential_parameters"][f])
                assert n["scoring_basis"].count(phrases[n["attack_potential"][f]["label"]]) == 1


def test_there_are_benign_cases(results):
    assert sum(len(r.cases) for r in results.values()) >= 1
    assert all(r.counts["rejected"] == 0 for r in results.values())


def test_benign_cases_add_and_remove_no_violation(baseline, results):
    for system, r in results.items():
        i = baseline[system]
        for b in r.cases:
            mutant = json.loads(b.case.text)
            assert violations(mutant, i.item) == violations(i.tara, i.item)


def test_only_the_step_changes_and_its_total_stays(baseline, results):
    for system, r in results.items():
        i = baseline[system]
        for b in r.cases:
            before, after = node(i.tara, b.object_id), node(json.loads(b.case.text), b.object_id)
            assert after["attack_potential"]["total_score"] == \
                before["attack_potential"]["total_score"]
            assert {k for k in before if before[k] != after[k]} == \
                {"attack_potential", "scoring_basis"}
            stem = "/".join(b.edits[0].path.split("/")[:-3])
            assert all(e.path.startswith(stem + "/") for e in b.edits)


def test_the_basis_states_the_new_labels(baseline, results):
    for system, r in results.items():
        i = baseline[system]
        for b in r.cases:
            basis = node(json.loads(b.case.text), b.object_id)["scoring_basis"]
            old = node(i.tara, b.object_id)
            for f, label in b.labels:
                assert PHRASES[b.object_id][f][label] in basis
                assert PHRASES[b.object_id][f][old["attack_potential"][f]["label"]] not in basis


def test_window_of_opportunity_never_changes(results):
    for r in results.values():
        for b in r.cases:
            assert "window_of_opportunity" not in dict(b.labels)


def test_the_rule_reviewer_reports_nothing_new(baseline, results):
    for system, r in results.items():
        i = baseline[system]
        clean = review(ReviewCase("c-clean", i.tara, i.item, i.spec_text))
        for b in r.cases:
            found = review(ReviewCase("c-b", json.loads(b.case.text), i.item, i.spec_text))
            assert found == clean, b.labels


def test_pick_one_per_scenario(results):
    pool = [b for r in results.values() for b in r.cases]
    taken, near = pick(pool, 99, 295, "dev")
    keys = [(b.system, b.scenario_id) for b in taken]
    assert len(keys) == len(set(keys)) and near == len(pool) - len(taken)
    assert pick(list(reversed(pool)), 99, 295, "dev")[0] == taken
    assert len(pick(pool, 1, 295, "dev")[0]) == 1
    assert pick(pool, 0, 295, "dev")[0] == []


def test_v1_holds_benign_cases(tmp_path, repo):
    m = run_config(repo=repo, config=load_config(V1), out=tmp_path / "ds")
    records = {b["case_id"]: b for b in m["benign_cases"]}
    assert records
    for split, rec in m["samples"].items():
        n = sum(1 for b in records.values() if b["split"] == split)
        assert rec["benign"]["selected"] == n
        assert rec["selected"]["clean_or_benign"] == len(m["splits"][split]) + n
        assert rec["selected"]["clean_or_benign"] <= rec["quota"]["clean_or_benign"]
    for f in (tmp_path / "ds" / "labels").glob("*.json"):
        label = Label.from_dict(json.loads(f.read_text()))
        if label.case_type == "benign":
            assert label.case_id in records and label.defects == ()
            assert check_label(label) == []
            assert (tmp_path / "ds" / label.split / "cases" / label.case_id).is_dir()
            records.pop(label.case_id)
    assert records == {}


def test_implausible_labels_are_not_offered():
    """Labels that the step's text or the item definition rule out."""
    for factors in PHRASES.values():
        offered = {label for phrases in factors.values() for label in phrases}
        assert not offered & {"Layman", "Public", "Bespoke", "Multiple_Bespoke"}


def test_a_benign_label_with_defects_is_invalid():
    from tara_verification.contract import Defect, Effect, Location
    d = Defect("d1", "unsupported", "U1", "M", "synthetic", "local",
               Location("TS", "TS", "f"), (), (), Effect(False, False), ())
    label = Label("c-000000", Base("bbw", "x", "0" * 64, "1" * 64), "dev", "benign", 1, (d,))
    assert "benign case has defects" in check_label(label)


def test_check_case_rejects_wrong_benign_edits(baseline, results):
    i = baseline["bbw"]
    (b,) = results["bbw"].cases[:1]
    mutant = json.loads(b.case.text)
    assert check_case(i.tara, mutant, i.item, [], set(), i.spec_text, benign_edits=b.edits) == []
    wrong = (Edit(b.edits[0].path, "nonsense", b.edits[0].after), *b.edits[1:])
    assert any("'before'" in p for p in check_case(i.tara, mutant, i.item, [], set(),
                                                   i.spec_text, benign_edits=wrong))
    assert any("undeclared" in p for p in check_case(i.tara, mutant, i.item, [], set(),
                                                     i.spec_text, benign_edits=b.edits[1:]))


def test_one_label_on_a_step_that_is_not_the_lowest(baseline, monkeypatch):
    """AT-BRK-03-B1 (11) is above the tree's lowest step (10): one label may
    change alone when the tree score stays. Its phrase is patched in for the
    test only; the module leaves window_of_opportunity out."""
    i = baseline["bbw"]
    monkeypatch.setitem(PHRASES, "AT-BRK-03-B1", {"window_of_opportunity": {
        "Moderate": "a moderate opportunity", "Difficult_None": "a difficult opportunity",
        "Unlimited": "an unlimited opportunity"}})
    r = benign_cases(i, ["TS-BRK-03"])
    singles = [b for b in r.cases if b.object_id == "AT-BRK-03-B1"]
    assert [dict(b.labels) for b in singles] == [{"window_of_opportunity": "Difficult_None"}]
    (b,) = singles
    mutant = json.loads(b.case.text)
    (s,) = [s for s in mutant["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == "TS-BRK-03"]
    assert s["attack_tree"]["aggregated_attack_potential_score"] == 10
    assert node(mutant, "AT-BRK-03-B1")["attack_potential"]["total_score"] == 17


def test_without_a_quota_there_are_no_benign_cases(tmp_path, repo):
    data = json.loads(V1.read_text())
    data.pop("crosscheck", None)  # it covers the real v1 build only
    data.pop("patches", None)
    for split in data["splits"].values():
        split.pop("quota")
    data["operators"] = ["C4"]
    data["splits"]["test"]["operators"] = ["C4"]
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(data))
    m = run_config(repo=repo, config=load_config(path), out=tmp_path / "ds")
    assert m["benign_cases"] == []
    for systems in m["splits"].values():
        for part in systems.values():
            assert part["benign"]["selected"] == 0


def test_evaluation_groups_false_positives_by_case_type():
    from tara_verification.evaluation.match import CaseMatch, FindingResult
    from tara_verification.evaluation.metrics import grouped
    base = Base("bbw", "x", "0" * 64, "1" * 64)
    labels = {"c-b": Label("c-b", base, "dev", "benign", 1, ())}
    fp = FindingResult(0, {"category": "unsupported",
                           "location": {"scenario_id": "TS", "object_id": "AT", "field": "f"}},
                       "fp")
    table = grouped(labels, [CaseMatch("c-b", "benign", [fp])])["case_type"]
    assert table["benign"]["fp"] == 1 and table["benign"]["defects"] == 0
