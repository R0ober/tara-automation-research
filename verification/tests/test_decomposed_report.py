"""False-positive classes and the holdout totals (experiments/decomposed/report_d.py).
Real cases are those of v1 dev and tune; holdout is a copy of tune cases."""

import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments/decomposed"))

import report_d as rp  # noqa: E402

from tara_verification.evaluation.metrics import wilson  # noqa: E402

TUNE = ROOT / "datasets/dev-ext/tune"
# Clean and correct steps of both systems, an I4 step, a C8 requirement.
CASES = ["c-22c335", "c-de5c78", "c-7f1c1c", "c-2a30d5", "c-17b02f", "c-18dcd1", "c-404eeb"]


def f(object_id, scenario_id="TS-BRK-01", category="infeasible", field="technical_detail"):
    return {"category": category, "claim": f"claim on {object_id}",
            "location": {"scenario_id": scenario_id, "object_id": object_id, "field": field},
            "evidence": [{"document": "tara", "object_id": object_id, "field": field,
                          "quote": "x", "relation": "quote"}]}


def write_run(root, findings, split="somewhere/dev"):
    run = root / "run"
    run.mkdir(parents=True)
    (run / "config.json").write_text(json.dumps({
        "run_id": "run", "reviewer": "llm_d", "cases": CASES,
        "dataset": {"split": "dev", "split_dir": split}, "input_hashes": {}}))
    for cid in CASES:
        d = run / "cases" / cid
        d.mkdir(parents=True)
        fs = findings.get(cid, [])
        status = {"case_id": cid, "status": "ok", "error": None, "retried": False,
                  "model_calls": 1, "latency_s": 1.0, "n_findings": len(fs),
                  "usage": {"prompt_tokens": 1, "completion_tokens": 1, "estimated": False}}
        for name, doc in (("status", status), ("findings", {"case_id": cid, "findings": fs}),
                          ("evidence", {"case_id": cid, "findings": [
                              {"evidence": [], "all_resolved": True, "none_resolved": False}
                              for _ in fs]})):
            (d / f"{name}.json").write_text(json.dumps(doc))
    (run / "summary.json").write_text(json.dumps(
        {"latency_s": 7.0, "requests": {"distinct": 5, "budget_stops": 2, "invalid": 0}}))
    return run


def classes(tmp_path, findings):
    numbers, out = rp.report(TUNE, write_run(tmp_path, findings))
    return numbers, [(r["case_id"], r["object_id"], r["class"], r["state"]) for r in out["rows"]]


def test_each_class(tmp_path):
    b3 = f("AT-BRK-01-B3")
    numbers, rows = classes(tmp_path, {
        "c-22c335": [b3], "c-7f1c1c": [b3, f("AT-BRK-01-B4")],
        "c-17b02f": [f("AT-BRK-01-B4")],                                    # the I4 defect
        "c-404eeb": [f("AT-BRK-01-B4", category="unsupported"),             # wrong category
                     f("AT-BRK-01-B3", field="title")],                     # edited companion
        "c-18dcd1": [f("CSR-BRK-04.2", "TS-BRK-04", "unsupported", "description")]})
    assert sorted(rows) == [
        ("c-18dcd1", "CSR-BRK-04.2", "c", None), ("c-22c335", "AT-BRK-01-B3", "a", "unchanged"),
        ("c-404eeb", "AT-BRK-01-B3", "a", "edited"), ("c-404eeb", "AT-BRK-01-B4", "c", None),
        ("c-7f1c1c", "AT-BRK-01-B3", "a", "unchanged"), ("c-7f1c1c", "AT-BRK-01-B4", "b", None)]
    assert numbers["tp_fp_fn"] == [1, 6, 2]
    assert numbers["a_baseline_objects"] == {"findings": 3, "per_case": 0.429, "distinct": 1,
                                             "distinct_unchanged": 1, "on_edited_text": 1}
    assert numbers["b_correct_added_steps"] == {"steps": 2, "steps_reported": 1}
    assert (numbers["c_wrong_category"], numbers["other_fp"]) == (2, 0)
    assert numbers["recall"]["L infeasible I4"] == {"defects": 2, "tp": 1, "ci95": wilson(1, 2)}
    assert numbers["recall_by_tier"] == {"L": {"defects": 3, "tp": 1, "ci95": wilson(1, 3)},
                                         "M": {"defects": 0, "tp": 0, "ci95": None}}
    assert (numbers["budget_stops"], numbers["latency_s"]) == (2, 7.0)


def test_a_finding_that_the_clean_case_also_has_is_a_baseline_finding(tmp_path):
    # In c-18dcd1 the requirement holds a defect, but the clean case has the same finding.
    x = f("CSR-BRK-04.2", "TS-BRK-04", "unsupported", "description")
    _, rows = classes(tmp_path, {"c-22c335": [x], "c-18dcd1": [x]})
    assert rows == [("c-22c335", "CSR-BRK-04.2", "a", "unchanged"),
                    ("c-18dcd1", "CSR-BRK-04.2", "a", "edited")]


def test_findings_on_a_known_issue_are_listed_with_their_claim(tmp_path, capsys):
    x = f("CSR-BRK-02.1", "TS-BRK-02", "contradiction", "description")
    run = write_run(tmp_path, {"c-22c335": [x], "c-7f1c1c": [x]})
    assert rp.main(["--dataset", str(TUNE), "--run", str(run)]) == 0
    text = capsys.readouterr().out
    assert "known B2 x2 contradiction CSR-BRK-02.1 description: claim on CSR-BRK-02.1" in text
    numbers, out = rp.report(TUNE, run)
    assert (numbers["tp_fp_fn"][1], numbers["known_issue"], out["rows"]) == (0, 2, [])
    assert numbers["fp_upper_bound"] == {"findings": 2, "per_case": 0.286}


def test_tune_has_five_correct_added_steps(tmp_path):
    metrics = {"cases": [{"case_id": p.stem} for p in (TUNE / "labels").glob("*.json")],
               "findings": []}
    assert len(rp.classify(TUNE, write_run(tmp_path, {}), metrics)["added_correct"]) == 5


def test_model_runs_add_requests_and_time(tmp_path, capsys):
    run = write_run(tmp_path, {})
    summary = {"run_id": "m", "requests": {"distinct": 5, "budget_stops": 2}, "latency_s": 7.0,
               "status_counts": {"ok": 7}, "suspected_truncation_cases": ["c-22c335"]}
    (run / "summary.json").write_text(json.dumps(summary))
    a = write_run(tmp_path / "a", {})  # as reviewer A: no requests, latency per case only
    (a / "summary.json").write_text(json.dumps({"run_id": "a", "model_calls": 7}))
    assert rp.main(["--dataset", str(TUNE), "--run", str(run), "--model-run", str(run),
                    "--model-run", str(a)]) == 0
    out = capsys.readouterr().out
    got = json.JSONDecoder().raw_decode(out)[0]["model_runs"]
    assert got[0] == {"run_id": "m", "requests": 5, "budget_stops": 2,
                      "suspected_truncations": 1, "status_counts": {"ok": 7}, "latency_s": 7.0}
    assert (got[1]["requests"], got[1]["budget_stops"], got[1]["latency_s"]) == (7, None, 7.0)
    assert "c-22c335" not in out


@pytest.fixture
def holdout(tmp_path):
    ds = tmp_path / "x/holdout"
    for cid in CASES:
        shutil.copytree(TUNE / "dev/cases" / cid, ds / "dev/cases" / cid)
        (ds / "labels").mkdir(exist_ok=True)
        shutil.copy2(TUNE / "labels" / f"{cid}.json", ds / "labels")
    ledger = tmp_path / "ledger.json"
    ledger.write_text(json.dumps([{"look": 1, "run_id": "run"}]))
    return ds, ledger


def test_holdout_prints_totals_only(tmp_path, holdout, capsys):
    ds, ledger = holdout
    run = write_run(tmp_path, {"c-7f1c1c": [f("AT-BRK-01-B4")]}, split=str(ds / "dev"))
    args = ["--dataset", str(ds), "--run", str(run)]
    assert rp.main([*args, "--holdout-look", "1"], ledger=ledger) == 0
    out = capsys.readouterr()
    assert json.loads(out.out)["b_correct_added_steps"] == {"steps": 2, "steps_reported": 1}
    for word in ("c-", "AT-", "CSR-", "TS-", "claim"):
        assert word not in out.out + out.err
    for extra in ([], ["--holdout-look", "2"], ["--holdout-look", "1", "--out", "f.json"]):
        assert rp.main([*args, *extra], ledger=ledger) == 2
    assert not list(tmp_path.rglob("f.json"))


def test_a_holdout_run_is_recognized_by_its_record(tmp_path, holdout):
    ds, ledger = holdout
    run = write_run(tmp_path, {}, split=str(ds / "dev"))
    assert rp.main(["--dataset", str(TUNE), "--run", str(run)], ledger=ledger) == 2


def test_an_error_on_holdout_shows_no_detail(tmp_path, holdout, capsys):
    ds, ledger = holdout
    run = write_run(tmp_path, {}, split=str(ds / "dev"))
    (ds / "labels/c-17b02f.json").unlink()
    assert rp.main(["--dataset", str(ds), "--run", str(run), "--holdout-look", "1"],
                   ledger=ledger) == 2
    assert "c-17b02f" not in capsys.readouterr().err


def test_details_on_tune(tmp_path, capsys):
    run = write_run(tmp_path, {"c-7f1c1c": [f("AT-BRK-01-B4")]})
    out = tmp_path / "o.json"
    assert rp.main(["--dataset", str(TUNE), "--run", str(run), "--out", str(out)]) == 0
    assert "b - x1 infeasible AT-BRK-01-B4" in capsys.readouterr().out
    assert json.loads(out.read_text())["rows"][0]["case_id"] == "c-7f1c1c"
