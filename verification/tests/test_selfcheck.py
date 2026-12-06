"""The minimal self-check score of a reviewer on a labelled split."""

import pytest

from tara_verification.contract import Base, Defect, Effect, Evidence, Finding, Label, Location
from tara_verification.injection.__main__ import main as inject
from tara_verification.review.rules.__main__ import main as run_reviewer
from tara_verification.selfcheck import main, matches, score

TS = "TS-BRK-01"


def _loc(obj, field="f", ts=TS):
    return Location(ts, obj, field)


def _defect(obj, operator="C3", category="contradiction", accepted=()):
    return Defect("d1", category, operator, "M", "synthetic", "local", _loc(obj),
                  tuple(_loc(a) for a in accepted), (), Effect(False, False), ())


def _label(case_id, *defects):
    return Label(case_id, Base("bbw", "x", "", ""), "dev", "single" if defects else "clean",
                 295, defects)


def _finding(obj, field="g", category="contradiction", ts=TS):
    return Finding(category, _loc(obj, field, ts), "claim",
                   (Evidence("tara", obj, field, "q"),))


# Matching


def test_field_is_not_a_match_condition():
    assert matches(_finding("A", field="other"), _defect("A"))


@pytest.mark.parametrize("f", [
    _finding("A", category="unsupported"),
    _finding("A", ts="TS-BRK-02"),
    _finding("B"),
])
def test_category_scenario_and_object_must_agree(f):
    assert not matches(f, _defect("A"))


def test_accepted_location_matches():
    assert matches(_finding("ROOT"), _defect("LEAF", accepted=("ROOT",)))


# Counting


def test_recall_and_false_positives_per_operator():
    labels = [_label("c1", _defect("A", "C3")), _label("c2", _defect("B", "C3")),
              _label("c3", _defect("C", "C4"))]
    findings = {"c1": [_finding("A"), _finding("A", field="h")],  # duplicate: no FP
                "c2": [_finding("X")],                            # miss and one FP
                "c3": [_finding("C"), _finding("Y"), _finding("Z")]}
    s = score(labels, findings, known=set())
    assert (s["C3"].cases, s["C3"].detected, s["C3"].false_positives, s["C3"].missed) == \
        (2, 1, 1, ["c2"])
    assert (s["C4"].cases, s["C4"].detected, s["C4"].false_positives) == (1, 1, 2)
    assert s["C3"].recall == 0.5


def test_known_violation_is_not_a_false_positive():
    labels = [_label("c1", _defect("A"))]
    findings = {"c1": [_finding("A"), _finding("AT-BRK-02-B2", field="target_interface")]}
    s = score(labels, findings, known={("bbw", "AT-BRK-02-B2", "target_interface")})
    assert s["C3"].false_positives == 0


def test_known_violation_needs_the_same_field():
    labels = [_label("c1", _defect("A"))]
    findings = {"c1": [_finding("AT-BRK-02-B2", field="target_component")]}
    s = score(labels, findings, known={("bbw", "AT-BRK-02-B2", "target_interface")})
    assert s["C3"].false_positives == 1


def test_clean_case_counts_every_finding_as_false_positive():
    s = score([_label("c1")], {"c1": [_finding("A")]}, known=set())
    assert (s["clean"].cases, s["clean"].detected, s["clean"].false_positives) == (1, 0, 1)
    assert s["clean"].recall == 0


def test_case_without_findings_is_a_miss():
    s = score([_label("c1", _defect("A"))], {}, known=set())
    assert s["C3"].missed == ["c1"]


# Command line, end to end on an injected dataset


@pytest.fixture(scope="module")
def reviewed(tmp_path_factory, repo):
    root = tmp_path_factory.mktemp("score")
    dataset, found = root / "v0", root / "findings"
    assert inject(["--repo", str(repo), "--system", "bbw", "--scenarios", "TS-BRK-01",
                   "--operators", "C1a,C1b,C3,C4", "--seed", "295",
                   "--out", str(dataset)]) == 0
    assert run_reviewer(["--split", str(dataset / "dev"), "--out", str(found)]) == 0
    return dataset, found


def test_rule_reviewer_finds_every_dev_defect(reviewed, capsys):
    dataset, found = reviewed
    assert main(["--dataset", str(dataset), "--run", str(found)]) == 0
    rows = capsys.readouterr().out.splitlines()
    assert rows[0].split() == ["operator", "cases", "detected", "recall", "false", "positives"]
    for row in rows[1:-1]:
        op, cases, detected, recall, fp = row.split()
        assert cases == detected and recall == "100%" and fp == "0", row
    assert rows[-1].split() == ["clean", "1", "0", "-", "0"]  # the baseline, no FP
    assert [r.split()[0] for r in rows[1:]] == ["C1a", "C1b", "C3", "C4", "clean"]


def test_missing_findings_file_is_an_error(reviewed, tmp_path, capsys):
    dataset, _ = reviewed
    assert main(["--dataset", str(dataset), "--run", str(tmp_path)]) == 2
    assert "no findings.json" in capsys.readouterr().err


def test_unknown_split_is_an_error(reviewed, capsys):
    dataset, found = reviewed
    assert main(["--dataset", str(dataset), "--split", "test", "--run", str(found)]) == 2
    assert "no labels" in capsys.readouterr().err
