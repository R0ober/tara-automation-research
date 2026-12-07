"""Step 1 of the rule-based reviewer: input, output, engine and command line.

The tests use the injector only to build a dataset to read. The reviewer
itself never imports the injector (see test_reviewer_does_not_import_injection).
"""

import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tara_verification.contract import Evidence, Finding, check_finding
from tara_verification.injection.__main__ import main as inject
from tara_verification.review.layout import case_id_of
from tara_verification.review.rules import (CaseError, load_case, load_files, load_split,
                                             load_split_context, review)
from tara_verification.review.rules.case import Case
from tara_verification.review.rules.__main__ import main
from tara_verification.review.rules.finding import absent, finding, quote, to_jsonl

SRC = Path(__file__).resolve().parents[1] / "src"
REVIEW = SRC / "tara_verification" / "review"


@pytest.fixture(scope="session")
def dataset(tmp_path_factory, repo):
    out = tmp_path_factory.mktemp("ds") / "v0"
    assert inject(["--repo", str(repo), "--system", "bbw", "--scenarios", "TS-BRK-01",
                   "--operators", "C1a,C3", "--seed", "295", "--out", str(out)]) == 0
    return out


@pytest.fixture
def files(tmp_path, bbw):
    tara, item = tmp_path / "reference-tara.json", tmp_path / "item-definition.json"
    tara.write_text(json.dumps(bbw.tara), "utf-8")
    item.write_bytes(bbw.item_bytes)
    return tara, item


def _sample(category="contradiction", ts="TS-BRK-01", obj="AT-BRK-01-B3", field="x"):
    return finding(category, ts, obj, field, "claim", [quote("tara", obj, field, 15)])


# Input


def test_load_split_reads_every_case(dataset):
    cases = load_split(dataset / "dev")
    ids = sorted(p.name for p in (dataset / "dev" / "cases").iterdir())
    assert [c.case_id for c in cases] == ids
    assert all(c.tara["threat_scenarios_and_attack_trees"] for c in cases)
    assert cases[0].item["components"] and cases[0].spec_text


def test_load_case_matches_load_split(dataset):
    first = load_split(dataset / "dev")[0]
    assert load_case(dataset / "dev", first.case_id) == first


def test_dataset_root_is_not_a_split(dataset):
    with pytest.raises(CaseError, match="no cases/ directory"):
        load_split(dataset)


def test_load_files_without_spec(files):
    case = load_files(*files)
    assert case.case_id == "reference-tara" and case.spec_text == ""


def test_invalid_json_is_a_case_error(tmp_path, files):
    bad = tmp_path / "bad.json"
    bad.write_text("{", "utf-8")
    with pytest.raises(CaseError, match="invalid JSON"):
        load_files(bad, files[1])


# Findings and engine


def test_helpers_build_valid_evidence():
    q, a = quote("tara", "N", "f", 15), absent("item_definition", "COMP-X")
    assert q == Evidence("tara", "N", "f", "15", "quote")
    assert a == Evidence("item_definition", None, None, "COMP-X", "absent")
    assert check_finding(finding("infeasible", "TS", "N", "f", "c", [q, a])) == []


def test_review_sorts_and_removes_duplicates(files):
    b, a = _sample(obj="B"), _sample(obj="A")
    out = review(load_files(*files), checks=[lambda c: [b, a], lambda c: [a]])
    assert out == [a, b]


def test_review_order_does_not_depend_on_evidence_order(files):
    """Two findings that differ only in evidence still get a fixed order."""
    x = finding("contradiction", "TS", "N", "f", "c", [quote("tara", "N", "f", "x")])
    y = finding("contradiction", "TS", "N", "f", "c", [quote("tara", "N", "f", "y")])
    case = load_files(*files)
    for merge in (False, True):
        assert review(case, checks=[lambda c: [y, x]], merge=merge) == \
            review(case, checks=[lambda c: [x, y]], merge=merge)
    assert review(case, checks=[lambda c: [y, x]], merge=False) == [x, y]


# Merging per object (ADR 0001 matches on category, scenario_id and object_id)


def test_findings_on_one_object_are_merged(files):
    a = finding("contradiction", "TS", "N", "b.field", "Second.", [quote("tara", "N", "b", "2")])
    b = finding("contradiction", "TS", "N", "a.field", "First.", [quote("tara", "N", "a", "1"),
                                                                  quote("tara", "N", "b", "2")])
    (m,) = review(load_files(*files), checks=[lambda c: [a, b]])
    assert m.location.field == "a.field"
    assert m.claim == "First. Second."
    assert [e.quote for e in m.evidence] == ["1", "2"]


@pytest.mark.parametrize("other", [
    finding("unsupported", "TS", "N", "f", "c", [quote("tara", "N", "f", "1")]),
    finding("contradiction", "TS", "M", "f", "c", [quote("tara", "M", "f", "1")]),
    finding("contradiction", "TS2", "N", "f", "c", [quote("tara", "N", "f", "1")]),
])
def test_findings_that_evaluation_tells_apart_stay_separate(files, other):
    one = finding("contradiction", "TS", "N", "f", "c", [quote("tara", "N", "f", "1")])
    assert len(review(load_files(*files), checks=[lambda c: [one, other]])) == 2


def test_c1a_on_the_summary_gives_one_finding(bbw):
    """An undefined damage ID in the summary row breaks the reference and the copy of
    the detail. Both symptoms are on TS-BRK-01, so the reviewer reports one finding."""
    import copy
    tara = copy.deepcopy(bbw.tara)
    tara["traceability_and_risk_summary"][0]["damage_id"] = "DS-BRK-08"
    found = [f for f in review(Case("test", tara, bbw.item, bbw.spec_text))
             if f.location.scenario_id == "TS-BRK-01"]
    assert len(found) == 1
    assert "not defined" in found[0].claim and "summary row" in found[0].claim


def test_review_rejects_invalid_findings(files):
    def bad_check(case):
        return [_sample(category="wrong")]
    with pytest.raises(ValueError, match="bad_check returned an invalid finding"):
        review(load_files(*files), checks=[bad_check])


def test_review_rejects_empty_location(files):
    with pytest.raises(ValueError, match="empty location field"):
        review(load_files(*files), checks=[lambda c: [_sample(field="")]])


def test_jsonl_round_trip():
    f = _sample()
    line = to_jsonl([f])
    assert line.endswith("\n") and Finding.from_dict(json.loads(line)) == f
    assert to_jsonl([]) == ""


# Command line


def test_cli_writes_a_run_directory(tmp_path, dataset):
    run = tmp_path / "run"
    assert main(["--split", str(dataset / "dev"), "--out", str(run)]) == 0
    cases = sorted(p.name for p in (dataset / "dev" / "cases").iterdir())
    config = json.loads((run / "config.json").read_text("utf-8"))
    assert config["reviewer"] == "rules" and config["cases"] == cases
    assert config["dataset"] == {"split_dir": str(dataset / "dev"), "split": "dev",
                                 "tara_file": None}
    assert set(config["input_hashes"]) == {
        "context/item-definition.json", "context/functional-specification.txt",
        *(f"cases/{c}/tara.json" for c in cases)}
    assert sorted(p.name for p in (run / "cases").iterdir()) == cases
    for c in cases:
        names = sorted(p.name for p in (run / "cases" / c).iterdir())
        assert names == ["evidence.json", "findings.json", "status.json"]
        status = json.loads((run / "cases" / c / "status.json").read_text("utf-8"))
        findings = json.loads((run / "cases" / c / "findings.json").read_text("utf-8"))
        assert status["status"] == "ok" and status["n_findings"] == len(findings["findings"])


def test_cli_evidence_of_every_finding_resolves(tmp_path, dataset):
    run = tmp_path / "run"
    assert main(["--split", str(dataset / "dev"), "--out", str(run)]) == 0
    unresolved = [(p.parent.name, e)
                  for p in run.glob("cases/*/evidence.json")
                  for f in json.loads(p.read_text("utf-8"))["findings"]
                  for e in f["evidence"] if not e["resolved"]]
    assert unresolved == []


def test_cli_records_are_deterministic(tmp_path, dataset):
    a, b = tmp_path / "a", tmp_path / "b"
    assert main(["--split", str(dataset / "dev"), "--out", str(a)]) == 0
    assert main(["--split", str(dataset / "dev"), "--out", str(b)]) == 0
    assert {p.relative_to(a): p.read_bytes() for p in a.glob("cases/*/*")} == \
           {p.relative_to(b): p.read_bytes() for p in b.glob("cases/*/*")}


def test_cli_refuses_non_empty_out(tmp_path, dataset, capsys):
    out = tmp_path / "run"
    args = ["--split", str(dataset / "dev"), "--out", str(out)]
    assert main(args) == 0
    assert main(args) == 2 and "not empty" in capsys.readouterr().err
    assert main([*args, "--overwrite"]) == 0
    (out / "notes.txt").write_text("keep", "utf-8")
    assert main([*args, "--overwrite"]) == 2
    assert "refusing to delete" in capsys.readouterr().err
    assert (out / "notes.txt").exists()


def test_cli_overwrite_keeps_foreign_files_under_cases(tmp_path, dataset, capsys):
    out = tmp_path / "run"
    args = ["--split", str(dataset / "dev"), "--out", str(out)]
    assert main(args) == 0
    case = next((out / "cases").iterdir())
    (case / "my-notes.md").write_text("keep", "utf-8")
    assert main([*args, "--overwrite"]) == 2
    assert f"cases/{case.name}/my-notes.md" in capsys.readouterr().err
    assert (case / "my-notes.md").exists()


def test_cli_refuses_a_symlinked_run_dir(tmp_path, dataset, capsys):
    real = tmp_path / "real"
    assert main(["--split", str(dataset / "dev"), "--out", str(real)]) == 0
    link = tmp_path / "link"
    link.symlink_to(real)
    assert main(["--split", str(dataset / "dev"), "--out", str(link), "--overwrite"]) == 2
    assert "not a directory" in capsys.readouterr().err
    assert (real / "config.json").exists()


def test_clean_case_id_uses_the_raw_bytes(tmp_path, dataset, files):
    tara, _ = files
    crlf = tmp_path / "crlf.json"
    crlf.write_bytes(tara.read_bytes().replace(b"\n", b"\r\n") + b"\r\n")
    case = load_split_context(dataset / "dev", crlf)
    assert case.case_id == case_id_of(crlf.read_bytes().decode("utf-8"))


def test_cli_overwrite_refuses_another_reviewers_run(tmp_path, dataset, capsys):
    out = tmp_path / "run"
    out.mkdir()
    (out / "config.json").write_text(json.dumps({"reviewer": "llm_a"}), "utf-8")
    assert main(["--split", str(dataset / "dev"), "--out", str(out), "--overwrite"]) == 2
    assert "not a rule-reviewer run" in capsys.readouterr().err
    assert (out / "config.json").exists()


def test_cli_clean_baseline_run(tmp_path, dataset, files):
    tara, _ = files
    run = tmp_path / "clean"
    assert main(["--split", str(dataset / "dev"), "--tara-file", str(tara),
                 "--out", str(run)]) == 0
    config = json.loads((run / "config.json").read_text("utf-8"))
    (cid,) = config["cases"]
    assert cid == case_id_of(tara.read_text("utf-8"))
    assert config["dataset"]["tara_file"] == str(tara)
    assert f"tara_file:{tara.name}" in config["input_hashes"]
    findings = json.loads((run / "cases" / cid / "findings.json").read_text("utf-8"))
    assert findings["findings"] == []  # the development baseline has no finding


def test_case_context_overrides_split_context(tmp_path, dataset):
    split = tmp_path / "dev"
    shutil.copytree(dataset / "dev", split)
    first, second = sorted(p.name for p in (split / "cases").iterdir())[:2]
    own = json.loads((split / "context" / "item-definition.json").read_text("utf-8"))
    own["marker"] = "own context"
    (split / "cases" / first / "item-definition.json").write_text(json.dumps(own), "utf-8")
    (split / "cases" / first / "functional-specification.txt").write_text("own spec", "utf-8")
    cases = {c.case_id: c for c in load_split(split)}
    assert cases[first].item["marker"] == "own context"
    assert cases[first].spec_text == "own spec"
    assert "marker" not in cases[second].item


def test_case_with_half_a_context_is_an_error(tmp_path, dataset):
    split = tmp_path / "dev"
    shutil.copytree(dataset / "dev", split)
    first = sorted(p.name for p in (split / "cases").iterdir())[0]
    (split / "cases" / first / "functional-specification.txt").write_text("spec", "utf-8")
    with pytest.raises(CaseError, match="item-definition.json"):
        load_split(split)


def test_cli_single_tara_prints_to_stdout(tmp_path, bbw_5ed3ae1, capsys):
    tara, item = tmp_path / "reference-tara.json", tmp_path / "item-definition.json"
    tara.write_text(json.dumps(bbw_5ed3ae1.tara), "utf-8")
    item.write_bytes(bbw_5ed3ae1.item_bytes)
    assert main(["--tara", str(tara), "--item", str(item)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1  # B1 is the only finding on BBW at 5ed3ae1
    assert json.loads(lines[0])["location"]["object_id"] == "AT-BRK-02-B2"


@pytest.mark.parametrize("extra, message", [
    ([], "--split needs --out"),
    (["--out", "x", "--item", "x.json"], "--item and --spec are used with --tara only"),
])
def test_cli_split_argument_errors(dataset, capsys, extra, message):
    assert main(["--split", str(dataset / "dev"), *extra]) == 2
    assert message in capsys.readouterr().err


def test_cli_tara_needs_item(files, capsys):
    assert main(["--tara", str(files[0])]) == 2
    assert "--tara needs --item" in capsys.readouterr().err


def test_module_entry_point(repo):
    r = subprocess.run([sys.executable, "-m", "tara_verification.review.rules", "--help"],
                       capture_output=True, text=True, env={"PYTHONPATH": str(SRC)}, cwd=repo)
    assert r.returncode == 0 and "--split" in r.stdout


# Independence


def test_reviewer_does_not_import_injection():
    """The reviewer must not share code with the injector or its validator."""
    for path in REVIEW.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.ImportFrom):
                # Covers "from ...injection import x" and "from ... import injection".
                names = [node.module or "", *(a.name for a in node.names)]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.Name | ast.Attribute):
                # Dynamic imports (importlib, __import__) are not allowed at all.
                name = node.id if isinstance(node, ast.Name) else node.attr
                assert name not in ("importlib", "import_module", "__import__"), \
                    f"{path.name} uses {name}"
                continue
            else:
                continue
            assert not any("injection" in n for n in names), f"{path.name} imports {names}"


def test_reviewer_loads_no_injection_module():
    r = subprocess.run(
        [sys.executable, "-c",
         "import sys, tara_verification.review.rules.__main__; "
         "print([m for m in sys.modules if 'injection' in m])"],
        capture_output=True, text=True, env={"PYTHONPATH": str(SRC)})
    assert r.returncode == 0 and r.stdout.strip() == "[]"


def test_cli_out_is_a_file(tmp_path, dataset, capsys):
    out = tmp_path / "findings"
    out.write_text("x", "utf-8")
    assert main(["--split", str(dataset / "dev"), "--out", str(out)]) == 2
    assert "not a directory" in capsys.readouterr().err
