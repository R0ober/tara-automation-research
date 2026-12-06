import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from review_fixtures import finding, make_split, tara
from test_match import defect
from tara_verification.evaluation.__main__ import main as eval_main
from tara_verification.evaluation.baseline import build_table
from tara_verification.evaluation.issues import default_table_path, load_table
from tara_verification.evaluation.metrics import prf, wilson
from tara_verification.review.llm.__main__ import main as review_main
from tara_verification.review.llm.reviewer_a import case_id_of

SRC = Path(__file__).resolve().parents[1] / "src" / "tara_verification"


@pytest.mark.parametrize("k, n, expected", [
    (0, 10, [0.0, 0.2775]),
    (5, 10, [0.2366, 0.7634]),
    (10, 10, [0.7225, 1.0]),
    (1, 1, [0.2065, 1.0]),
    (8, 23, [0.1881, 0.5511]),
])
def test_metrics_wilson(k, n, expected):
    assert wilson(k, n) == pytest.approx(expected, abs=1e-4)


def test_wilson_empty_and_prf():
    assert wilson(0, 0) is None
    m = prf(tp=3, fp=1, fn=1)
    assert (m["precision"], m["recall"], m["f1"]) == (0.75, 0.75, 0.75)
    assert prf(0, 0, 0)["precision"] is None


def test_issues_table_up_to_date(repo):
    """baseline_issues.json equals what the generator derives from the baselines."""
    committed = json.loads(default_table_path().read_text("utf-8"))
    assert build_table(repo) == committed


def test_issues_table_content():
    table = load_table()
    bbw = next(v for v in table.values() if v["system"] == "bbw")
    codes = {d["code"]: d["object_ids"] for d in bbw["known_defects"]}
    assert codes == {"B1": ["AT-BRK-02-B2"], "B2": ["CSR-BRK-02.1", "CSR-BRK-03.1"],
                     "B3": ["INT-ETH-TSN-BRAKE"], "B9": ["tara_metadata"]}
    prefixes = [(d["code"], d.get("field_prefix")) for d in bbw["known_defects"]]
    assert prefixes == [("B1", None), ("B2", None), ("B3", None), ("B9", "version"),
                        ("B9", "date"), ("B9", "item_definition_version")]
    nulls = {(d["object_id"], d["field"]) for d in bbw["non_defects"] if d["code"] == "null-risk"}
    assert ("TS-BRK-02", "risk_determination.inherent_risk_value") in nulls
    assert ("TS-BRK-04", "traceability_and_risk_summary.inherent_risk") in nulls
    assert ("AT-BRK-04-B1", "attack_potential") in nulls
    ota = next(v for v in table.values() if v["system"] == "ota-adas")
    ota_nulls = {o for o, f in ((d["object_id"], d["field"]) for d in ota["non_defects"])}
    assert {"TS-OTA-01", "TS-OTA-02"} <= ota_nulls
    b7 = [d for d in ota["non_defects"] if d["code"] == "B7"]
    assert [(d["object_id"], d["field"]) for d in b7] == [("AT-OTA-03-B1", "target_interface")]
    b3 = next(d for d in bbw["known_defects"] if d["code"] == "B3")
    assert b3["document"] == "item_definition" and "not in the TARA" in b3["note"]


def test_rev_scoped_known_defects_only_on_their_baseline():
    """The B9 date extension belongs to the 5ed3ae1 baseline only; later baselines fixed it."""
    from tara_verification.evaluation.issues import build_entry
    from tara_verification.injection.load import BASELINE_REV
    tara = {"threat_scenarios_and_attack_trees": [], "traceability_and_risk_summary": []}
    old = {(d["code"], d.get("field_prefix"))
           for d in build_entry("bbw", BASELINE_REV, "x", tara)["known_defects"]}
    new = {(d["code"], d.get("field_prefix"))
           for d in build_entry("bbw", "05c511e" + "0" * 33, "x", tara)["known_defects"]}
    assert {("B9", "date"), ("B9", "item_definition_version")} <= old
    assert old - new == {("B9", "date"), ("B9", "item_definition_version")}
    assert ("B9", "version") in new


def test_reviewer_no_eval_import():
    review = SRC / "review"
    for path in review.rglob("*.py"):
        text = path.read_text("utf-8")
        imports = re.findall(r"^\s*(?:from|import)\s+(\S+)", text, re.MULTILINE)
        assert not [i for i in imports if "evaluation" in i or "injection" in i], path
        assert "labels/" not in text, path  # no hard-coded label path
    code = ("import sys, tara_verification.review.llm.__main__, "
            "tara_verification.review.evidence; "
            "bad = [m for m in sys.modules if m.startswith(('tara_verification.evaluation', "
            "'tara_verification.injection'))]; print(bad); sys.exit(1 if bad else 0)")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env={"PYTHONPATH": str(SRC.parent)})
    assert r.returncode == 0, r.stdout + r.stderr


def make_dataset(root):
    """Two injected cases plus labels; base hash points to a table entry."""
    base_doc = tara()
    cases = {"c-aaaaaa": tara("COMP-ZZ"), "c-bbbbbb": tara(score=99)}
    split = make_split(root, cases)
    labels = root / "labels"
    labels.mkdir()
    base = {"system": "demo", "tag": "t", "tara_sha256": "a" * 64, "item_sha256": "b" * 64}
    d1 = defect("d1", "AT-1-B1", "target_component")
    d2 = defect("d2", "AT-1-B1", "attack_potential.total_score",
                accepted=[("AT-1-ROOT", "aggregated_attack_potential_score")])
    for cid, d in (("c-aaaaaa", d1), ("c-bbbbbb", d2)):
        (labels / f"{cid}.json").write_text(json.dumps({
            "case_id": cid, "base": base, "split": "dev", "case_type": "single", "seed": 1,
            "defects": [d]}), "utf-8")
    clean = root / "clean" / "demo.tara.json"
    clean.parent.mkdir()
    clean.write_text(json.dumps(base_doc, indent=2) + "\n", "utf-8")
    table = {"a" * 64: {"system": "demo", "rev": "t",
                        "canonical_sha256": __import__("hashlib").sha256(
                            clean.read_bytes()).hexdigest(),
                        "known_defects": [{"code": "B1", "object_ids": ["CSR-1.2"], "note": ""}],
                        "non_defects": [{"code": "null-risk", "object_id": "TS-1",
                                         "field": "traceability_and_risk_summary.residual_risk",
                                         "note": ""}]}}
    (root / "issues.json").write_text(json.dumps(table), "utf-8")
    return split, labels, clean


def test_end_to_end_fake_client(tmp_path):
    split, labels, clean = make_dataset(tmp_path / "ds")
    clean_id = case_id_of(clean.read_text("utf-8"))
    hit = finding("AT-1-B1", "target_component", evidence=[
        {"document": "item_definition", "object_id": None, "field": None, "quote": "COMP-ZZ",
         "relation": "absent"},
        {"document": "tara", "object_id": "AT-1-B1", "field": "target_component",
         "quote": "COMP-ZZ", "relation": "quote"}])
    responses = {
        "c-aaaaaa": {"findings": [hit, hit, finding("CSR-1.2", "target_component")]},
        "c-bbbbbb": ["not json", "still not json"],
        clean_id: f"```json\n{json.dumps({'findings': [finding('TS-1', 'traceability_and_risk_summary.residual_risk')]})}\n```",
    }
    (tmp_path / "responses.json").write_text(json.dumps(responses), "utf-8")
    cfg = tmp_path / "fake.json"
    cfg.write_text(json.dumps({"backend": "fake", "model": "fake", "context_tokens": 100000,
                               "responses_file": "responses.json"}), "utf-8")
    runs = tmp_path / "runs"
    common = ["--split-dir", str(split), "--config", str(cfg), "--runs-dir", str(runs)]
    assert review_main(common + ["--run-id", "r"]) == 0
    assert review_main(common + ["--run-id", "r-clean", "--tara-file", str(clean)]) == 0
    out = tmp_path / "eval"
    assert eval_main(["--labels", str(labels), "--run", str(runs / "r"),
                      "--clean-run", str(runs / "r-clean"), "--out", str(out),
                      "--issues", str(tmp_path / "ds/issues.json")]) == 0
    m = json.loads((out / "metrics.json").read_text())
    t = m["totals"]
    assert (t["tp"], t["fp"], t["fn"], t["duplicate"], t["known_issue"]) == (1, 0, 1, 1, 1)
    assert (t["precision"], t["recall"]) == (1.0, 0.5)
    assert m["reviewer"]["status_counts"] == {"ok": 1, "invalid_output": 1, "error": 0}
    assert m["reviewer"]["model_calls"] == 3  # 1 + (1 + retry)
    assert m["evidence"] == {"findings": 3, "evidence_resolved_on_coarser_path": 0,
                             "all_evidence_unresolved": 1,
                             "all_evidence_unresolved_rate": 0.3333,
                             "any_evidence_unresolved": 1,
                             "any_evidence_unresolved_rate": 0.3333}
    assert m["groups"]["operator"]["C1a"] == {"defects": 2, "tp": 1, "fn": 1, "recall": 0.5,
                                             "recall_ci95": [0.0945, 0.9055]}
    c = m["clean"]
    assert c["baseline_verified"] and c["fp"] == 1 and c["fp_non_defect"] == 1
    report = (out / "report.md").read_text()
    for heading in ("## Summary", "## By group", "## Per case", "## False positives",
                    "## Clean baseline"):
        assert heading in report
    assert "TS-1 / TS-1 / traceability_and_risk_summary.residual_risk" in report
    views = m["views"]
    # The hit cites target_component, the defect's own field: a TP in every view.
    assert (views["field_level"]["tp"], views["field_level"]["fn"]) == (1, 1)
    assert views["differential"]["baseline_persistent"] == 0
    assert views["differential"]["tp"] == t["tp"]
    assert "## Matching views" in report and "Recall by operator" in report
    assert "intervals assume that cases are independent" in report


def test_evaluation_refuses_swapped_runs(tmp_path):
    split, labels, clean = make_dataset(tmp_path / "ds")
    (tmp_path / "r.json").write_text("{}", "utf-8")
    cfg = tmp_path / "fake.json"
    cfg.write_text(json.dumps({"backend": "fake", "model": "fake", "context_tokens": 100000,
                               "responses_file": "r.json"}), "utf-8")
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--runs-dir",
                        str(runs), "--run-id", "c", "--tara-file", str(clean)]) == 0
    assert eval_main(["--labels", str(labels), "--run", str(runs / "c"),
                      "--out", str(tmp_path / "e")]) == 2


def test_report_lists_suspected_truncation_separately(tmp_path):
    split, labels, clean = make_dataset(tmp_path / "ds")
    (tmp_path / "r.json").write_text("{}", "utf-8")
    cfg = tmp_path / "fake.json"
    cfg.write_text(json.dumps({"backend": "fake", "model": "fake", "context_tokens": 100000,
                               "responses_file": "r.json"}), "utf-8")
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--runs-dir",
                        str(runs), "--run-id", "r"]) == 0
    # Mark one case as a real-server truncation and the other as a context error.
    for cid, patch in (("c-aaaaaa", {"suspected_truncation": True, "truncation_reasons": [
                            "call 1: prompt_tokens 100 < 80% of estimated 900"]}),
                       ("c-bbbbbb", {"status": "error", "error":
                            "ContextExceededError: the server rejected the request"})):
        path = runs / "r/cases" / cid / "status.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), **patch}), "utf-8")
    out = tmp_path / "eval"
    assert eval_main(["--labels", str(labels), "--run", str(runs / "r"), "--out", str(out),
                      "--issues", str(tmp_path / "ds/issues.json")]) == 0
    m = json.loads((out / "metrics.json").read_text())
    assert [t["case_id"] for t in m["reviewer"]["suspected_truncation"]] == ["c-aaaaaa"]
    assert [e["case_id"] for e in m["reviewer"]["context_exceeded"]] == ["c-bbbbbb"]
    assert {c["case_id"]: c["suspected_truncation"] for c in m["cases"]} == \
        {"c-aaaaaa": True, "c-bbbbbb": False}
    report = (out / "report.md").read_text()
    assert "## Suspected truncation and context errors" in report
    assert "| Suspected truncation (cases) | 1 |" in report
    assert "| Context exceeded errors (cases) | 1 |" in report
    assert "prompt_tokens 100 < 80% of estimated 900" in report


def test_report_has_no_truncation_section_when_clean(tmp_path):
    split, labels, clean = make_dataset(tmp_path / "ds")
    (tmp_path / "r.json").write_text("{}", "utf-8")
    cfg = tmp_path / "fake.json"
    cfg.write_text(json.dumps({"backend": "fake", "model": "fake", "context_tokens": 100000,
                               "responses_file": "r.json"}), "utf-8")
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--runs-dir",
                        str(runs), "--run-id", "r"]) == 0
    out = tmp_path / "eval"
    assert eval_main(["--labels", str(labels), "--run", str(runs / "r"), "--out", str(out),
                      "--issues", str(tmp_path / "ds/issues.json")]) == 0
    assert "## Suspected truncation" not in (out / "report.md").read_text()


def test_report_shows_runtime(tmp_path):
    split, labels, clean = make_dataset(tmp_path / "ds")
    (tmp_path / "r.json").write_text("{}", "utf-8")
    cfg = tmp_path / "fake.json"
    cfg.write_text(json.dumps({"backend": "fake", "model": "fake", "context_tokens": 100000,
                               "responses_file": "r.json"}), "utf-8")
    runtime = {"model": {"file": "rev-m.gguf", "repo": "org/m", "revision": "rev",
                         "sha256": "ee" * 32},
               "llama_image": {"file": "i.sif", "source": "docker://img@sha256:1",
                               "sha256": "ff" * 32},
               "gpu": {"name": "NVIDIA L40S"}, "server_args": ["serve"]}
    (tmp_path / "rt.json").write_text(json.dumps(runtime), "utf-8")
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--runs-dir",
                        str(runs), "--run-id", "r", "--runtime-info",
                        str(tmp_path / "rt.json")]) == 0
    out = tmp_path / "eval"
    assert eval_main(["--labels", str(labels), "--run", str(runs / "r"), "--out", str(out),
                      "--issues", str(tmp_path / "ds/issues.json")]) == 0
    assert json.loads((out / "metrics.json").read_text())["run"]["runtime"] == runtime
    report = (out / "report.md").read_text()
    assert "`rev-m.gguf` from `org/m` @ `rev`" in report and "GPU: `NVIDIA L40S`" in report


def test_evidence_stats_counts_coarser_path():
    from tara_verification.evaluation.metrics import evidence_stats
    rows = [{"evidence_resolved": [True, True], "evidence_coarser_path": [True, False]},
            {"evidence_resolved": [True], "evidence_coarser_path": [True]},
            {"evidence_resolved": None, "evidence_coarser_path": None}]
    assert evidence_stats(rows)["evidence_resolved_on_coarser_path"] == 2


def test_views_demote_template_findings(tmp_path):
    """A finding repeated on the clean baseline is baseline_persistent in the
    differential view; at another field than the defect it is an FP in the
    field-level view. The main view counts both as TPs."""
    split, labels, clean = make_dataset(tmp_path / "ds")
    clean_id = case_id_of(clean.read_text("utf-8"))
    template = finding("AT-1-B1", "attack_potential.total_score")
    responses = {"c-aaaaaa": {"findings": [template]}, "c-bbbbbb": {"findings": [template]},
                 clean_id: {"findings": [template]}}
    (tmp_path / "responses.json").write_text(json.dumps(responses), "utf-8")
    cfg = tmp_path / "fake.json"
    cfg.write_text(json.dumps({"backend": "fake", "model": "fake", "context_tokens": 100000,
                               "responses_file": "responses.json", "temperature": 0}),
                   "utf-8")
    runs = tmp_path / "runs"
    common = ["--split-dir", str(split), "--config", str(cfg), "--runs-dir", str(runs)]
    assert review_main(common + ["--run-id", "r"]) == 0
    assert review_main(common + ["--run-id", "r-clean", "--tara-file", str(clean)]) == 0
    out = tmp_path / "eval"
    assert eval_main(["--labels", str(labels), "--run", str(runs / "r"),
                      "--clean-run", str(runs / "r-clean"), "--out", str(out),
                      "--issues", str(tmp_path / "ds/issues.json")]) == 0
    m = json.loads((out / "metrics.json").read_text())
    main, fl, diff = m["totals"], m["views"]["field_level"], m["views"]["differential"]
    assert main["tp"] == 2
    # c-aaaaaa's defect is at target_component (field-level FP); c-bbbbbb's is at
    # total_score itself (still a TP at field level).
    assert (fl["tp"], fl["fp"], fl["fn"]) == (1, 1, 1)
    assert [d["case_id"] for d in fl["main_tp_not_tp_here"]] == ["c-aaaaaa"]
    assert (diff["tp"], diff["fp"], diff["fn"], diff["baseline_persistent"]) == (0, 0, 2, 2)
    assert diff["recall"] == 0.0 and diff["recall_ci95"] is not None
    assert diff["precision"] is None  # no TP or FP left
    assert [d["outcome"] for d in diff["main_tp_not_tp_here"]] == ["baseline_persistent"] * 2
    report = (out / "report.md").read_text()
    assert "Main-view TPs that are not TPs in the differential view" in report
    assert "With temperature 0" in report


def test_differential_view_needs_clean_run(tmp_path):
    split, labels, clean = make_dataset(tmp_path / "ds")
    (tmp_path / "r.json").write_text("{}", "utf-8")
    cfg = tmp_path / "fake.json"
    cfg.write_text(json.dumps({"backend": "fake", "model": "fake", "context_tokens": 100000,
                               "responses_file": "r.json"}), "utf-8")
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--runs-dir",
                        str(runs), "--run-id", "r"]) == 0
    out = tmp_path / "eval"
    assert eval_main(["--labels", str(labels), "--run", str(runs / "r"), "--out", str(out),
                      "--issues", str(tmp_path / "ds/issues.json")]) == 0
    m = json.loads((out / "metrics.json").read_text())
    assert m["views"]["differential"] is None and m["views"]["field_level"] is not None
    assert "The differential view needs --clean-run." in (out / "report.md").read_text()
