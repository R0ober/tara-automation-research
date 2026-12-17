import hashlib
import json

import pytest

from review_fixtures import make_split
from tara_verification.review.llm import postfilter as pf


def scored_tara(label="Proficient", score=3, aggregate=None):
    leaf = {"node_id": "AT-1-B1", "target_interface": "INT-X",
            "technical_detail": "The attacker needs physical access to the board.",
            "attack_potential": {"specialist_expertise": {"label": label, "score": score},
                                 "total_score": score}}
    return {
        "tara_metadata": {"version": "1.0.0", "methodology": {
            "attack_potential_parameters": {
                "specialist_expertise": {"Layman": 0, "Proficient": 3}}}},
        "threat_scenarios_and_attack_trees": [{
            "threat_scenario_id": "TS-1",
            "attack_tree": {"node_id": "AT-1-ROOT", "gate": "OR",
                            "aggregated_attack_potential_score": aggregate,
                            "children": [leaf]},
            "risk_determination": {"inherent_risk_value": None},
        }],
        "traceability_and_risk_summary": [{"threat_scenario_id": "TS-1", "residual_risk": None}],
    }


def f(object_id, field, category="contradiction", scenario_id="TS-1", evidence=None):
    return {"category": category,
            "location": {"scenario_id": scenario_id, "object_id": object_id, "field": field},
            "claim": "Something is wrong.",
            "evidence": evidence if evidence is not None else
            [{"document": "tara", "object_id": object_id, "field": field, "quote": "3",
              "relation": "quote"}]}


def ev(document, field, quote, object_id="X", relation="quote"):
    return {"document": document, "object_id": object_id, "field": field, "quote": quote,
            "relation": relation}


# ------------------------------------------------------------ definitions

def test_normalize_field_drops_list_indices():
    assert pf.normalize_field("attack_tree.children.0.attack_potential.x.score") == \
        "attack_tree.children.attack_potential.x.score"
    assert pf.normalize_field(None) == ""


@pytest.mark.parametrize("e, expected", [
    (ev("functional_specification", None, "debug", object_id=None), True),
    (ev("tara", "technical_detail", "x"), True),
    (ev("tara", "attack_tree.children.0.scoring_basis", "x"), True),
    (ev("tara", "unscored_pedal_message_case", "x"), True),
    (ev("tara", "attack_potential.equipment.score", "0"), False),
    (ev("tara", None, "x"), False),
    (ev("item_definition", "physical_access.debug_authentication_required", "false"), False),
    (ev("item_definition", "x", "Not specified"), False),
    (ev("item_definition", "x", "Cabin access and physical access"), True),
    (ev("item_definition", None, "COMP-Z", object_id=None, relation="absent"), False),
    (ev("tara", "technical_detail", None), False),
])
def test_free_text(e, expected):
    assert pf.is_free_text(e) is expected


# ------------------------------------------------------------ F1

def test_f1_drops_a_finding_on_a_null_value_of_any_category():
    t = scored_tara()
    for cat in ("unsupported", "contradiction", "infeasible"):
        assert pf.rule_f1(f("AT-1-ROOT", "aggregated_attack_potential_score", cat), t)
    assert pf.rule_f1(f("TS-1", "risk_determination.inherent_risk_value"), t)
    assert pf.rule_f1(f("TS-1", "traceability_and_risk_summary.residual_risk"), t)


def test_f1_keeps_non_null_missing_and_unknown_locations():
    t = scored_tara(aggregate=3)
    assert pf.rule_f1(f("AT-1-ROOT", "aggregated_attack_potential_score"), t) is None
    assert pf.rule_f1(f("AT-1-B1", "no_such_field"), t) is None
    assert pf.rule_f1(f("AT-9", "aggregated_attack_potential_score"), t) is None


# ------------------------------------------------------------ F2

def test_f2_drops_contradictions_on_mechanical_fields_without_free_text():
    t = scored_tara()
    for obj, field in (("AT-1-B1", "attack_potential.total_score"),
                       ("AT-1-B1", "target_interface"),
                       ("TS-1", "attack_tree.children.0.attack_potential.specialist_expertise.score"),
                       ("TS-1", "risk_determination.inherent_risk_value"),
                       ("TS-1", "traceability_and_risk_summary.inherent_risk"),
                       ("TS-1", "associated_damage_scenario.impact_ratings.Safety.rating")):
        assert pf.rule_f2(f(obj, field), t), field


def test_f2_keeps_other_categories_partly_checked_fields_and_free_text():
    t = scored_tara()
    assert pf.rule_f2(f("AT-1-B1", "target_interface", "infeasible"), t) is None
    assert pf.rule_f2(f("TS-1", "risk_determination.inherent_risk_value", "unsupported"),
                      t) is None
    for field in ("attack_potential.specialist_expertise.label", "scoring_basis",
                  "technical_detail"):
        assert pf.rule_f2(f("AT-1-B1", field), t) is None, field
    assert pf.rule_f2(f("TS-1", "traceability_and_risk_summary.treatment_decision"), t) is None
    assert pf.rule_f2(f("tara_metadata", "methodology.risk_matrix", scenario_id="tara_metadata"),
                      t) is None
    with_text = f("AT-1-B1", "attack_potential.total_score",
                  evidence=[ev("tara", "attack_potential.total_score", "3"),
                            ev("tara", "scoring_basis", "Needs an expert.")])
    assert pf.rule_f2(with_text, t) is None


# ------------------------------------------------------------ F3a

def test_f3a_drops_value_for_value_claims_on_the_methodology_table():
    t = scored_tara()
    table = "methodology.attack_potential_parameters.specialist_expertise"
    assert pf.rule_f3a(f("tara_metadata", table + ".Proficient"), t)
    assert pf.rule_f3a(f("tara_metadata", table), t)
    assert pf.rule_f3a(f("tara_metadata", table, scenario_id="tara_metadata"), t)


def test_f3a_drops_label_claims_on_a_consistent_node():
    t = scored_tara()
    assert pf.rule_f3a(f("AT-1-B1", "attack_potential.specialist_expertise.label"), t)
    assert pf.rule_f3a(f("AT-1-B1", "attack_potential.specialist_expertise.score"), t)
    assert pf.rule_f3a(f("TS-1", "attack_tree.children.0.attack_potential."
                                 "specialist_expertise.score"), t)


@pytest.mark.parametrize("tara_args", [
    {"score": 4},                 # score differs from the table
    {"label": "Guru", "score": 3},  # label not in the table
    {"score": True},              # a boolean is not a score
])
def test_f3a_keeps_claims_when_the_node_disagrees_with_the_table(tara_args):
    t = scored_tara(**tara_args)
    table = "methodology.attack_potential_parameters.specialist_expertise"
    assert pf.rule_f3a(f("tara_metadata", table), t) is None
    assert pf.rule_f3a(f("AT-1-B1", "attack_potential.specialist_expertise.label"), t) is None


def test_f3a_keeps_other_categories_free_text_unknown_factors_and_unrated_nodes():
    t = scored_tara()
    label = "attack_potential.specialist_expertise.label"
    assert pf.rule_f3a(f("AT-1-B1", label, "unsupported"), t) is None
    stale = f("AT-1-B1", label, evidence=[ev("tara", label, "Proficient"),
                                          ev("tara", "scoring_basis", "Needs a team of experts.")])
    assert pf.rule_f3a(stale, t) is None
    assert pf.rule_f3a(f("AT-1-B1", "attack_potential.equipment.label"), t) is None
    assert pf.rule_f3a(f("AT-1-ROOT", "attack_potential.specialist_expertise.label"), t) is None
    assert pf.rule_f3a(f("AT-1-B1", "attack_potential.total_score"), t) is None


def test_parse_filters():
    assert pf.parse_filters("F3a,F1") == ("F1", "F3a")
    for bad in ("", "F3", "F1,F9"):
        with pytest.raises(pf.PostfilterError):
            pf.parse_filters(bad)


# ------------------------------------------------------------ run directory

def write_run(root, split, findings_by_case):
    run = root / "src-run"
    cases = sorted(findings_by_case)
    hashes = {}
    for cid in cases:
        data = (split / "cases" / cid / "tara.json").read_bytes()
        hashes[f"cases/{cid}/tara.json"] = hashlib.sha256(data).hexdigest()
    (run / "prompt").mkdir(parents=True)
    (run / "prompt" / "reviewer_a.system.txt").write_text("SYS", "utf-8")
    (run / "config.json").write_text(json.dumps(
        {"run_id": "src-run", "reviewer": "llm_a", "cases": cases, "input_hashes": hashes}),
        "utf-8")
    (run / "summary.json").write_text(json.dumps({"run_id": "src-run", "findings": 9}), "utf-8")
    for cid, fs in findings_by_case.items():
        d = run / "cases" / cid
        d.mkdir(parents=True)
        (d / "status.json").write_text(json.dumps({"case_id": cid, "status": "ok",
                                                   "n_findings": len(fs)}), "utf-8")
        (d / "findings.json").write_text(json.dumps(
            {"case_id": cid, "findings": fs, "dropped": []}), "utf-8")
        (d / "evidence.json").write_text(json.dumps(
            {"case_id": cid, "findings": [{"i": i} for i in range(len(fs))]}), "utf-8")
    return run


def test_run_postfilter_writes_a_run_that_evaluation_can_read(tmp_path):
    from tara_verification.evaluation.metrics import load_run
    split = make_split(tmp_path / "ds", {"c-aaaaaa": scored_tara(), "c-bbbbbb": scored_tara()})
    keep = f("AT-1-B1", "technical_detail", "infeasible",
             evidence=[ev("tara", "technical_detail", "needs physical access")])
    null = f("AT-1-ROOT", "aggregated_attack_potential_score", "unsupported")
    table = f("tara_metadata", "methodology.attack_potential_parameters.specialist_expertise")
    run = write_run(tmp_path, split, {"c-aaaaaa": [null, keep, table], "c-bbbbbb": [keep]})
    result = pf.run_postfilter(source=run, split_dir=split, filters=("F1", "F3a"),
                               run_id="src-run-f13a", runs_dir=tmp_path / "out")
    out = tmp_path / "out" / "src-run-f13a"
    assert (result.findings_in, result.findings_out) == (4, 2)
    loaded = load_run(out)
    assert loaded["cases"]["c-aaaaaa"]["findings"] == [keep]
    assert loaded["cases"]["c-aaaaaa"]["evidence"] == [{"i": 1}]  # kept in step with findings
    assert loaded["cases"]["c-aaaaaa"]["status"]["n_postfiltered"] == 2
    assert loaded["cases"]["c-bbbbbb"]["findings"] == [keep]
    config = loaded["config"]
    assert config["run_id"] == "src-run-f13a"
    assert config["postfilter"]["source_run_id"] == "src-run"
    assert config["postfilter"]["filters"] == ["F1", "F3a"]
    record = json.loads((out / "postfilter.json").read_text("utf-8"))
    assert [(d["case_id"], d["index"], d["rules"]) for d in record["dropped"]] == \
        [("c-aaaaaa", 0, ["F1"]), ("c-aaaaaa", 2, ["F3a"])]
    assert record["dropped"][0]["finding"] == null
    assert record["dropped_by_rule"] == {"F1": 1, "F3a": 1}
    assert json.loads((out / "summary.json").read_text("utf-8"))["findings"] == 2
    assert (out / "prompt" / "reviewer_a.system.txt").read_text("utf-8") == "SYS"


def test_run_postfilter_refuses_reused_ids_changed_inputs_and_labels(tmp_path):
    split = make_split(tmp_path / "ds", {"c-aaaaaa": scored_tara()})
    run = write_run(tmp_path, split, {"c-aaaaaa": []})
    pf.run_postfilter(source=run, split_dir=split, filters=("F1",), run_id="x",
                      runs_dir=tmp_path / "out")
    with pytest.raises(pf.PostfilterError, match="new run ID"):
        pf.run_postfilter(source=run, split_dir=split, filters=("F1",), run_id="x",
                          runs_dir=tmp_path / "out")
    (split / "cases" / "c-aaaaaa" / "tara.json").write_text("{}", "utf-8")
    with pytest.raises(pf.PostfilterError, match="differs"):
        pf.run_postfilter(source=run, split_dir=split, filters=("F1",), run_id="y",
                          runs_dir=tmp_path / "out")
    labels = tmp_path / "ds" / "labels"
    labels.mkdir()
    with pytest.raises(pf.PostfilterError, match="labels"):
        pf.run_postfilter(source=run, split_dir=labels, filters=("F1",), run_id="z",
                          runs_dir=tmp_path / "out")


def test_cli(tmp_path, capsys):
    split = make_split(tmp_path / "ds", {"c-aaaaaa": scored_tara()})
    run = write_run(tmp_path, split, {"c-aaaaaa": [
        f("AT-1-ROOT", "aggregated_attack_potential_score", "unsupported")]})
    code = pf.main(["--run", str(run), "--split-dir", str(split), "--filters", "F1",
                    "--run-id", "cli", "--runs-dir", str(tmp_path / "out")])
    assert code == 0
    assert "1 findings in, 0 kept, 1 dropped" in capsys.readouterr().err
    assert pf.main(["--run", str(run), "--split-dir", str(split), "--filters", "F7",
                    "--run-id", "cli2", "--runs-dir", str(tmp_path / "out")]) == 2
