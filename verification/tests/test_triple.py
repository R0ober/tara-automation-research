"""A5: triple cases built from three validated single cases."""

import json

import pytest

import tara_verification.injection.triple as triple_mod
from tara_verification.contract import Label, check_label
from tara_verification.injection.__main__ import generate, run_config
from tara_verification.injection.config import ConfigError, load_config
from tara_verification.injection.load import BASELINE_REV
from tara_verification.injection.validate import check_case
from tara_verification.injection.write import Case

OPS = ["C1a", "C1b", "C3", "C4"]


@pytest.fixture(scope="module")
def bbw_dev(baseline):
    return generate(baseline["bbw"], ["TS-BRK-01", "TS-BRK-04"], OPS, 295, "dev", triples=3)


def _triples(g):
    return [c for c in g.cases if c.triple is not None]


def test_triples_are_valid_and_spread(bbw_dev, bbw):
    triples = _triples(bbw_dev)
    assert len(triples) == 3 and bbw_dev.triples["accepted"] == 3
    used = set()
    for case in triples:
        defects = case.triple
        assert [d.defect_id for d in defects] == ["d1", "d2", "d3"]
        assert len({d.location.object_id for d in defects}) == 3
        paths = [e.path for d in defects for e in d.edits]
        assert len(paths) == len(set(paths))
        # Both scenarios of the split are used.
        assert {d.location.scenario_id for d in defects} == {"TS-BRK-01", "TS-BRK-04"}
        mutant = json.loads(case.text)
        expected = set()
        for d in defects:
            (single,) = [c for c in bbw_dev.cases if c.candidate is not None
                         and c.candidate.defect.edits == d.edits]
            assert single.case_id not in used  # a single is used once
            used.add(single.case_id)
            expected |= set(single.candidate.expected)
        assert check_case(bbw.tara, mutant, bbw.item, list(defects), expected,
                          bbw.spec_text) == []


def test_triples_are_deterministic(bbw_dev, baseline):
    again = generate(baseline["bbw"], ["TS-BRK-01", "TS-BRK-04"], OPS, 295, "dev", triples=3)
    assert [c.text for c in _triples(again)] == [c.text for c in _triples(bbw_dev)]


def test_no_triples_by_default(baseline):
    g = generate(baseline["ota-adas"], ["TS-OTA-02"], ["C1b"], 295, "dev")
    assert g.triples is None and not _triples(g)


def test_too_few_singles_stop_without_looping(bbw):
    singles = generate(bbw, ["TS-BRK-01"], ["C4"], 295, "dev").cases[:2]
    r = triple_mod.make_triples(bbw, [c for c in singles if c.candidate], 5, 295, "dev")
    assert r.cases == [] and r.counts["accepted"] == 0


def test_a_failed_triple_is_recorded(bbw, monkeypatch):
    g = generate(bbw, ["TS-BRK-01", "TS-BRK-04"], OPS, 295, "dev")
    singles = [c for c in g.cases if c.candidate is not None]
    monkeypatch.setattr(triple_mod, "check_case", lambda *a, **k: ["broken"])
    r = triple_mod.make_triples(bbw, singles, 1, 295, "dev")
    assert r.cases == [] and r.counts["rejected"] == r.counts["generated"] >= 1
    row = r.rejected[0]
    assert row.operator == "triple" and row.stage == "validate"
    assert row.reasons[0].startswith("singles c-") and row.reasons[1] == "broken"


def test_label_of_a_triple(bbw_dev, bbw):
    from tara_verification.injection.write import build_label
    label = build_label(_triples(bbw_dev)[0], bbw, "dev", 295)
    assert label.case_type == "triple" and len(label.defects) == 3
    bad = Label(label.case_id, label.base, "dev", "triple", 295, label.defects[:2])
    assert "triple case has 2 defects" in check_label(bad)


def test_config_triples(tmp_path, repo):
    data = {"name": "t", "seed": 295, "operators": ["C1a", "C1b"],
            "systems": {"ota-adas": {"rev": BASELINE_REV}},
            "splits": {"dev": {"scenarios": {"ota-adas": ["TS-OTA-02"]},
                               "triples": {"ota-adas": 2}}}}
    path = tmp_path / "c.json"
    path.write_text(json.dumps(data), "utf-8")
    out = tmp_path / "ds"
    manifest = run_config(repo=repo, config=load_config(path), out=out)
    assert manifest["splits"]["dev"]["ota-adas"]["triples"]["accepted"] == 2
    labels = [json.loads(p.read_text("utf-8")) for p in (out / "labels").glob("*.json")]
    assert sum(lab["case_type"] == "triple" for lab in labels) == 2


@pytest.mark.parametrize("triples, message", [
    ({"bbw": 2}, "has no scenarios here"),
    ({"ota-adas": -1}, "integer >= 0"),
    ([2], "must be an object"),
])
def test_invalid_triples(tmp_path, triples, message):
    data = {"name": "t", "seed": 1, "operators": ["C1a"],
            "systems": {"ota-adas": {"rev": BASELINE_REV}},
            "splits": {"dev": {"scenarios": {"ota-adas": ["TS-OTA-02"]}, "triples": triples}}}
    path = tmp_path / "c.json"
    path.write_text(json.dumps(data), "utf-8")
    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_rule_reviewer_finds_every_triple_defect(tmp_path, repo):
    """Acceptance: each defect of a triple is detected exactly when its single
    case is (the rule reviewer finds all of them)."""
    from tara_verification.evaluation.issues import load_table
    from tara_verification.evaluation.metrics import evaluate
    from tara_verification.review.rules.__main__ import main as rules_main
    out = tmp_path / "ds"
    run_config(repo=repo, config=load_config(
        __import__("pathlib").Path(__file__).resolve().parents[1] / "configs" / "dataset-v1.json"),
        out=out)
    run = tmp_path / "run"
    assert rules_main(["--split", str(out / "dev"), "--out", str(run)]) == 0
    metrics = evaluate(out / "labels", run, None, load_table())
    triples = [c for c in metrics["cases"] if c["case_type"] == "triple"]
    assert len(triples) == 4
    assert all(d["detected"] for c in triples for d in c["defects"])


# --- review fixes ------------------------------------------------------------------

def _singles(g):
    return [c for c in g.cases if c.candidate is not None]


def test_uneven_scenarios_still_draw(bbw_dev):
    """One single left in one scenario and many in the other: an A,B,B plan
    exists, so a draw never gives up."""
    singles = _singles(bbw_dev)
    a = [c for c in singles if c.candidate.site.scenario_id == "TS-BRK-01"][:1]
    b = [c for c in singles if c.candidate.site.scenario_id == "TS-BRK-04"][:7]
    for seed in range(100):
        group = triple_mod._draw(__import__("random").Random(seed), a + b, 2)
        assert group is not None
        assert sorted(c.candidate.site.scenario_id for c in group) == [
            "TS-BRK-01", "TS-BRK-04", "TS-BRK-04"]
    assert triple_mod._draw(__import__("random").Random(0), a, 2) is None


def test_score_chain_defects_of_one_scenario_are_not_combined(bbw_dev):
    singles = _singles(bbw_dev)
    chain = [c for c in singles if c.candidate.site.operator in ("C3", "C4")
             and c.candidate.site.scenario_id == "TS-BRK-01"]
    other = [c for c in singles if c.candidate.site.scenario_id == "TS-BRK-04"
             and c.candidate.site.operator == "C1a"]
    pair = [c for c in chain if c.candidate.site.object_id != chain[0].candidate.site.object_id]
    assert not triple_mod._compatible([chain[0], pair[0], other[0]])


def test_defects_sharing_a_location_or_violation_are_not_combined(bbw_dev):
    singles = _singles(bbw_dev)
    c4 = {c.candidate.site.field: c for c in singles
          if c.candidate.site.operator == "C4" and c.candidate.site.scenario_id == "TS-BRK-01"}
    root = c4["aggregated_attack_feasibility"]
    rd = c4["risk_determination.aggregated_attack_feasibility"]
    assert root.candidate.expected & rd.candidate.expected  # both expect the R-AGG
    other = [c for c in singles if c.candidate.site.scenario_id == "TS-BRK-04"][:1]
    assert not triple_mod._compatible([root, rd, *other])


def test_built_triples_follow_the_rules(bbw_dev):
    for case in _triples(bbw_dev):
        chain = [d.location.scenario_id for d in case.triple if d.operator in ("C3", "C4")]
        assert len(chain) == len(set(chain))


def test_cli_warns_when_fewer_triples_are_built(tmp_path, repo, capsys):
    from tara_verification.injection.__main__ import main
    data = {"name": "t", "seed": 295, "operators": ["C4"],
            "systems": {"ota-adas": {"rev": BASELINE_REV}},
            "splits": {"dev": {"scenarios": {"ota-adas": ["TS-OTA-01"]},
                               "triples": {"ota-adas": 5}}}}
    path = tmp_path / "c.json"
    path.write_text(json.dumps(data), "utf-8")
    assert main(["--repo", str(repo), "--config", str(path), "--out", str(tmp_path / "o")]) == 0
    assert "warning: dev ota-adas: 0 of 5 triples built" in capsys.readouterr().err


def test_evaluation_groups_by_case_type(tmp_path, repo):
    from tara_verification.evaluation.issues import load_table
    from tara_verification.evaluation.metrics import evaluate
    from tara_verification.review.rules.__main__ import main as rules_main
    data = {"name": "t", "seed": 295, "operators": ["C1a", "C1b"],
            "systems": {"ota-adas": {"rev": BASELINE_REV}},
            "splits": {"dev": {"scenarios": {"ota-adas": ["TS-OTA-02"]},
                               "triples": {"ota-adas": 1}}}}
    path = tmp_path / "c.json"
    path.write_text(json.dumps(data), "utf-8")
    out = tmp_path / "ds"
    run_config(repo=repo, config=load_config(path), out=out)
    run = tmp_path / "run"
    assert rules_main(["--split", str(out / "dev"), "--out", str(run)]) == 0
    metrics = evaluate(out / "labels", run, None, load_table())
    by_type = metrics["groups"]["case_type"]
    assert by_type["triple"]["defects"] == 3 and by_type["triple"]["recall"] == 1.0
    assert by_type["single"]["defects"] == 20
