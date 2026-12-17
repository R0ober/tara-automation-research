import hashlib
import json

import pytest

from review_fixtures import make_split, tara
from tara_verification.evaluation.metrics import load_run
from tara_verification.review import hybrid as hy


def f(category, object_id, field, claim="A claim.", evidence=None, scenario_id="TS-1"):
    return {"category": category,
            "location": {"scenario_id": scenario_id, "object_id": object_id, "field": field},
            "claim": claim,
            "evidence": evidence if evidence is not None else
            [{"document": "tara", "object_id": object_id, "field": field, "quote": "x",
              "relation": "quote"}]}


PROSE = {"document": "tara", "object_id": "AT-1-B1", "field": "scoring_basis",
         "quote": "Needs an expert team.", "relation": "quote"}


def write_run(root, run_id, reviewer, split, findings_by_case, **config_extra):
    run = root / run_id
    cases = sorted(findings_by_case)
    hashes = {f"cases/{c}/tara.json": hashlib.sha256(
        (split / "cases" / c / "tara.json").read_bytes()).hexdigest() for c in cases}
    run.mkdir(parents=True)
    (run / "config.json").write_text(json.dumps(
        {"run_id": run_id, "reviewer": reviewer, "cases": cases, "input_hashes": hashes,
         **config_extra}), "utf-8")
    for c, fs in findings_by_case.items():
        d = run / "cases" / c
        d.mkdir(parents=True)
        (d / "findings.json").write_text(json.dumps({"case_id": c, "findings": fs}), "utf-8")
        (d / "evidence.json").write_text(json.dumps({"case_id": c, "findings": []}), "utf-8")
        status = {"case_id": c, "status": "ok", "n_findings": len(fs), "model_calls": 1,
                  "usage": {"prompt_tokens": 10, "completion_tokens": 2}, "latency_s": 1.0}
        (d / "status.json").write_text(json.dumps(status), "utf-8")
    return run


@pytest.fixture
def split(tmp_path):
    return make_split(tmp_path / "ds", {"c-aaaaaa": tara(), "c-bbbbbb": tara("COMP-B")})


RULE = f("contradiction", "AT-1-B1", "attack_potential.total_score", "Rule claim.")


def h1(tmp_path, split, llm_findings, rules=None, run_id="h1", **llm_extra):
    rules_run = write_run(tmp_path / "runs", "rules", "rules", split,
                          rules or {"c-aaaaaa": [RULE], "c-bbbbbb": []})
    llm_run = write_run(tmp_path / "runs", "llm", "llm_b", split, llm_findings, **llm_extra)
    summary = hy.run_hybrid(rules_run=rules_run, llm_run=llm_run, split_dir=split,
                            run_id=run_id, runs_dir=tmp_path / "out")
    out = tmp_path / "out" / run_id
    return summary, out, json.loads((out / "hybrid.json").read_text())


# ------------------------------------------------------------ duplicate key

def test_four_part_key_keeps_a_finding_on_another_field_of_the_same_object(tmp_path, split):
    same = f("contradiction", "AT-1-B1", "attack_potential.total_score", "LLM same field.",
             evidence=[PROSE])
    other_field = f("contradiction", "AT-1-B1", "scoring_basis", "LLM stale rationale.",
                    evidence=[PROSE])
    other_category = f("unsupported", "AT-1-B1", "attack_potential.total_score",
                       "LLM other category.")
    summary, out, record = h1(tmp_path, split,
                              {"c-aaaaaa": [same, other_field, other_category], "c-bbbbbb": []})
    kept = json.loads((out / "cases/c-aaaaaa/findings.json").read_text())["findings"]
    assert [x["claim"] for x in kept] == ["Rule claim.", "LLM stale rationale.",
                                          "LLM other category."]
    assert record["cases"]["c-aaaaaa"]["findings"] == [
        {"source": "rules", "index": 0}, {"source": "llm", "index": 1},
        {"source": "llm", "index": 2}]
    assert [(x["index"], x["why"]) for x in record["cases"]["c-aaaaaa"]["removed"]] == \
        [(0, "duplicate")]
    assert (summary["llm_duplicate"], summary["llm_kept"], summary["findings"]) == (1, 2, 3)


def test_field_is_compared_without_list_indices(tmp_path, split):
    rules = {"c-aaaaaa": [f("contradiction", "TS-1", "attack_tree.children.attack_potential."
                            "total_score", "Rule claim.")], "c-bbbbbb": []}
    llm = f("contradiction", "TS-1", "attack_tree.children.0.attack_potential.total_score",
            evidence=[PROSE])
    _, _, record = h1(tmp_path, split, {"c-aaaaaa": [llm], "c-bbbbbb": []}, rules=rules)
    assert record["cases"]["c-aaaaaa"]["removed"][0]["why"] == "duplicate"


@pytest.mark.parametrize("field", ["", None])
def test_empty_field_falls_back_to_the_three_part_key(field):
    rule = [f("contradiction", "AT-1-B1", "attack_potential.total_score")]
    assert hy.is_duplicate(f("contradiction", "AT-1-B1", field), rule)
    assert not hy.is_duplicate(f("infeasible", "AT-1-B1", field), rule)
    assert not hy.is_duplicate(f("contradiction", "AT-1-ROOT", field), rule)


# ------------------------------------------------------------ F2 on the LLM side

def test_f2_applies_to_the_llm_side_only(tmp_path, split):
    mechanical = f("contradiction", "AT-1-B1", "attack_potential.feasibility_rating", "Mech.")
    rules = {"c-aaaaaa": [RULE, f("contradiction", "AT-1-ROOT",
                                  "aggregated_attack_feasibility", "Rule mech.")],
             "c-bbbbbb": []}
    summary, out, record = h1(tmp_path, split, {"c-aaaaaa": [mechanical], "c-bbbbbb": []},
                              rules=rules)
    kept = json.loads((out / "cases/c-aaaaaa/findings.json").read_text())["findings"]
    assert [x["claim"] for x in kept] == ["Rule claim.", "Rule mech."]
    assert record["cases"]["c-aaaaaa"]["removed"][0]["why"] == "F2"
    assert summary["llm_f2"] == 1


@pytest.mark.parametrize("extra", [
    {"postfilter": {"filters": ["F1", "F2", "F3a"]}},
    {"source_run": {"postfilter": {"filters": ["F2"]}}},
])
def test_refuses_an_llm_run_that_went_through_f2(tmp_path, split, extra):
    with pytest.raises(hy.HybridError, match="already went through F2"):
        h1(tmp_path, split, {"c-aaaaaa": [], "c-bbbbbb": []}, **extra)


def test_accepts_an_llm_run_after_f1_and_f3a(tmp_path, split):
    summary, _, _ = h1(tmp_path, split, {"c-aaaaaa": [], "c-bbbbbb": []},
                       source_run={"postfilter": {"filters": ["F1", "F3a"]}})
    assert summary["findings"] == 1


# ------------------------------------------------------------ input guards

def test_refuses_different_cases(tmp_path, split):
    with pytest.raises(hy.HybridError, match="different cases"):
        h1(tmp_path, split, {"c-aaaaaa": []})


def test_refuses_a_tara_hash_mismatch(tmp_path, split):
    rules_run = write_run(tmp_path / "runs", "rules", "rules", split,
                          {"c-aaaaaa": [], "c-bbbbbb": []})
    llm_run = write_run(tmp_path / "runs", "llm", "llm_b", split,
                        {"c-aaaaaa": [], "c-bbbbbb": []})
    cfg = json.loads((llm_run / "config.json").read_text())
    cfg["input_hashes"]["cases/c-aaaaaa/tara.json"] = "0" * 64
    (llm_run / "config.json").write_text(json.dumps(cfg))
    with pytest.raises(hy.HybridError, match="TARA differs"):
        hy.run_hybrid(rules_run=rules_run, llm_run=llm_run, split_dir=split, run_id="x",
                      runs_dir=tmp_path / "out")
    # The runs agree, but the split changed since both reviewed it.
    rules_cfg = json.loads((rules_run / "config.json").read_text())
    (llm_run / "config.json").write_text(json.dumps({**cfg, "input_hashes":
                                                     rules_cfg["input_hashes"]}))
    (split / "cases" / "c-bbbbbb" / "tara.json").write_text("{}", "utf-8")
    with pytest.raises(hy.HybridError, match="TARA differs"):
        hy.run_hybrid(rules_run=rules_run, llm_run=llm_run, split_dir=split, run_id="y",
                      runs_dir=tmp_path / "out")


def test_never_reads_labels(tmp_path, split):
    labels = tmp_path / "ds" / "labels"
    labels.mkdir()
    with pytest.raises(hy.HybridError, match="labels"):
        rules_run = write_run(tmp_path / "runs", "rules", "rules", split,
                              {"c-aaaaaa": [], "c-bbbbbb": []})
        llm_run = write_run(tmp_path / "runs", "llm", "llm_b", split,
                            {"c-aaaaaa": [], "c-bbbbbb": []})
        hy.run_hybrid(rules_run=rules_run, llm_run=llm_run, split_dir=labels, run_id="x",
                      runs_dir=tmp_path / "out")
    under = write_run(labels, "rules2", "rules", split, {"c-aaaaaa": [], "c-bbbbbb": []})
    with pytest.raises(hy.HybridError, match="labels"):
        hy.run_hybrid(rules_run=under, llm_run=llm_run, split_dir=split, run_id="z",
                      runs_dir=tmp_path / "out")


def test_refuses_wrong_reviewers_and_reused_ids(tmp_path, split):
    h1(tmp_path, split, {"c-aaaaaa": [], "c-bbbbbb": []})
    runs = tmp_path / "runs"
    with pytest.raises(hy.HybridError, match="new run ID"):
        hy.run_hybrid(rules_run=runs / "rules", llm_run=runs / "llm", split_dir=split,
                      run_id="h1", runs_dir=tmp_path / "out")
    with pytest.raises(hy.HybridError, match="not a rule reviewer run"):
        hy.run_hybrid(rules_run=runs / "llm", llm_run=runs / "llm", split_dir=split,
                      run_id="h2", runs_dir=tmp_path / "out")
    with pytest.raises(hy.HybridError, match="not an LLM reviewer run"):
        hy.run_hybrid(rules_run=runs / "rules", llm_run=runs / "rules", split_dir=split,
                      run_id="h3", runs_dir=tmp_path / "out")


# ------------------------------------------------------------ output

def test_output_is_a_run_that_evaluation_reads(tmp_path, split):
    _, out, _ = h1(tmp_path, split, {"c-aaaaaa": [f("infeasible", "AT-1-B1", "technical_detail",
                                                     evidence=[PROSE])], "c-bbbbbb": []})
    loaded = load_run(out)
    assert len(loaded["cases"]["c-aaaaaa"]["findings"]) == 2
    assert len(loaded["cases"]["c-aaaaaa"]["evidence"]) == 2
    status = loaded["cases"]["c-aaaaaa"]["status"]
    assert status["usage"]["prompt_tokens"] == 10  # the LLM side's cost
    assert status["hybrid"] == {"rules": 1, "llm_in": 1, "llm_f2": 0, "llm_duplicate": 0,
                                "llm_kept": 1}
    config = loaded["config"]
    assert (config["reviewer"], config["rules_run_id"], config["llm_run_id"]) == \
        ("hybrid_h1", "rules", "llm")
    assert config["duplicate_key"] == ["scenario_id", "object_id", "category", "field"]


def test_status_takes_the_worse_side(tmp_path, split):
    llm_run = write_run(tmp_path / "runs", "llm", "llm_b", split,
                        {"c-aaaaaa": [], "c-bbbbbb": []})
    s = json.loads((llm_run / "cases/c-aaaaaa/status.json").read_text())
    s["status"], s["error"] = "error", "HTTP 500"
    (llm_run / "cases/c-aaaaaa/status.json").write_text(json.dumps(s))
    rules_run = write_run(tmp_path / "runs", "rules", "rules", split,
                          {"c-aaaaaa": [], "c-bbbbbb": []})
    hy.run_hybrid(rules_run=rules_run, llm_run=llm_run, split_dir=split, run_id="h",
                  runs_dir=tmp_path / "out")
    st = json.loads((tmp_path / "out/h/cases/c-aaaaaa/status.json").read_text())
    assert (st["status"], st["error"]) == ("error", "HTTP 500")


def test_cli(tmp_path, split, capsys):
    rules_run = write_run(tmp_path / "runs", "rules", "rules", split,
                          {"c-aaaaaa": [RULE], "c-bbbbbb": []})
    llm_run = write_run(tmp_path / "runs", "llm", "llm_b", split,
                        {"c-aaaaaa": [], "c-bbbbbb": []})
    args = ["--rules-run", str(rules_run), "--llm-run", str(llm_run), "--split-dir",
            str(split), "--run-id", "c", "--runs-dir", str(tmp_path / "out")]
    assert hy.main(args) == 0
    assert "1 rule findings" in capsys.readouterr().err
    assert hy.main(args) == 2
