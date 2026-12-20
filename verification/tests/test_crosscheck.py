"""B5: the cross-check of S/L labels by two annotator models and the author."""

import json
import shutil
from pathlib import Path

import pytest

from tara_verification.crosscheck import bundle as bundle_module
from tara_verification.crosscheck.__main__ import main, prompt_path
from tara_verification.crosscheck.compare import compare, load_decisions
from tara_verification.crosscheck.stats import cohen_kappa, gwet_ac1, raw_agreement
from tara_verification.crosscheck.targets import CrosscheckError, object_of, select
from tara_verification.evaluation.metrics import EvaluationError, load_run
from tara_verification.injection.__main__ import run_config
from tara_verification.injection.write import DatasetError
from tara_verification.injection.config import ConfigError, load_config
from tara_verification.review.llm.reviewer_a import load_prompt

HERE = Path(__file__).resolve().parent
V1 = HERE.parent / "configs" / "dataset-v1.json"
PATCHES = "verification/tests/fixtures/patches"


@pytest.fixture(scope="module")
def dataset(tmp_path_factory, repo):
    d = tmp_path_factory.mktemp("xc")
    data = json.loads(V1.read_text())
    data["patches"] = PATCHES
    # The v1 summary belongs to the real v1 build, not to this one.
    data.pop("crosscheck", None)
    # v1 has room for no benign case beyond its own; give the benign fixture
    # patch a place.
    for split in data["splits"].values():
        split["quota"]["clean_or_benign"] += 1
    # The I2/I3 template cases have their own test below; leaving them out
    # keeps the fake annotators of these tests at the three patch cases.
    for spec in (data, *data["splits"].values()):
        if "operators" in spec:
            spec["operators"] = [op for op in spec["operators"] if op not in ("I2", "I3")]
    (d / "cfg.json").write_text(json.dumps(data))
    run_config(repo=repo, config=load_config(d / "cfg.json"), out=d / "ds")
    return d / "ds"


@pytest.fixture(scope="module")
def targets(dataset):
    return {t.source["patch_id"]: t for t in select(dataset)}


def finding(category, loc, field="technical_detail"):
    return {"category": category,
            "location": {"scenario_id": loc[0], "object_id": loc[1], "field": field},
            "claim": "x", "evidence": [{"document": "tara", "object_id": loc[1],
                                        "field": field, "quote": "x", "relation": "quote"}]}


def at(target):
    loc = target.defect.location
    return (loc.scenario_id, loc.object_id), loc.field


def annotate(tmp_path, dataset, responses: dict[str, dict], *, export=True) -> dict:
    """Export the bundle and run one fake annotator per entry; return run dirs."""
    bundle = tmp_path / "bundle"
    if export:
        assert main(["export", "--dataset", str(dataset), "--out", str(bundle)]) == 0
    runs = {}
    for name, resp in responses.items():
        (tmp_path / f"r-{name}.json").write_text(json.dumps(resp))
        (tmp_path / f"{name}.json").write_text(json.dumps(
            {"backend": "fake", "model": f"fake-{name}", "context_tokens": 65536,
             "responses_file": f"r-{name}.json"}))
        assert main(["annotate", "--bundle", str(bundle), "--config",
                     str(tmp_path / f"{name}.json"), "--run-id", name,
                     "--runs-dir", str(tmp_path / "runs")]) in (0, 1)
        runs[name] = tmp_path / "runs" / name
    return runs


# ---------------------------------------------------------------- scope and bundle

def test_scope_is_the_hand_patches(dataset, targets):
    assert set(targets) == {"U3-BRK-04-seed-retry", "I4-BRK-04-moving",
                            "benign-BRK-04-title"}
    benign = targets["benign-BRK-04-title"]
    assert benign.kind == "benign" and benign.edited_objects == ("AT-BRK-04-B1",)
    assert targets["U3-BRK-04-seed-retry"].defect.tier == "L"
    labels = [json.loads(p.read_text()) for p in (dataset / "labels").glob("*.json")]
    c7 = {lb["case_id"] for lb in labels if any(d["operator"] == "C7" for d in lb["defects"])}
    assert c7 and not c7 & {t.case_id for t in targets.values()}


def test_object_of():
    tara = {"tara_metadata": {"methodology": {"x": 1}},
            "threat_scenarios_and_attack_trees": [{"threat_scenario_id": "TS-1", "attack_tree": {
                "node_id": "AT-1", "children": [{"node_id": "AT-1-B1", "score": 3}]}}],
            "traceability_and_risk_summary": [{"threat_scenario_id": "TS-1", "risk": 2}]}
    assert object_of(tara, "/threat_scenarios_and_attack_trees/0/attack_tree/children/0/score") \
        == "AT-1-B1"
    assert object_of(tara, "/threat_scenarios_and_attack_trees/0/attack_tree") == "AT-1"
    assert object_of(tara, "/traceability_and_risk_summary/0/risk") == "TS-1"
    assert object_of(tara, "/tara_metadata/methodology/x") == "tara_metadata"
    with pytest.raises(CrosscheckError):
        object_of(tara, "/threat_scenarios_and_attack_trees/5")


def test_the_bundle_holds_only_the_case_files(tmp_path, dataset, targets):
    out = tmp_path / "bundle"
    assert main(["export", "--dataset", str(dataset), "--out", str(out)]) == 0
    files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    assert len(files) == 3 * len(targets)
    for t in targets.values():
        for name, src in bundle_module.source_files(dataset, t).items():
            assert (out / "cases" / t.case_id / name).read_bytes() == src.read_bytes()
    assert not any(s in p for p in files for s in ("labels", "manifest", "dev", "test"))


def test_the_bundle_check_finds_leaks(tmp_path, dataset, targets):
    out = tmp_path / "bundle"
    bundle_module.export(dataset, list(targets.values()), out)
    t = next(iter(targets.values()))
    shutil.copy(dataset / "labels" / f"{t.case_id}.json", out / "cases" / t.case_id / "x.json")
    (out / "manifest.json").write_text("{}")
    found = bundle_module.problems(out, list(targets.values()))
    assert any("forbidden file" in p for p in found)
    assert any("not a case file" in p for p in found)
    assert any("label or a patch" in p for p in found)


def test_export_refuses_a_non_empty_directory(tmp_path, dataset, capsys):
    (tmp_path / "bundle").mkdir()
    (tmp_path / "bundle" / "old").write_text("x")
    assert main(["export", "--dataset", str(dataset), "--out", str(tmp_path / "bundle")]) == 2
    assert "not empty" in capsys.readouterr().err


# ---------------------------------------------------------------- annotate

def test_annotate_uses_the_annotator_prompt_without_a_second_request(tmp_path, dataset,
                                                                     targets):
    u3 = targets["U3-BRK-04-seed-retry"]
    runs = annotate(tmp_path, dataset, {"a": {u3.case_id: "not json"}})
    config = json.loads((runs["a"] / "config.json").read_text())
    assert config["reviewer"] == "annotator" and config["retry_invalid"] is False
    assert config["prompt"]["path"] == "prompt/annotator.system.txt"
    status = json.loads((runs["a"] / "cases" / u3.case_id / "status.json").read_text())
    assert status["status"] == "invalid_output" and status["model_calls"] == 1


def test_the_annotator_prompt_is_fixed_apart_from_the_reviewer_prompt():
    """It starts as a copy of reviewer A's prompt; tuning reviewer A on dev
    must not change the annotators, so it is a separate file."""
    assert prompt_path().read_text("utf-8") == load_prompt()
    assert prompt_path().name == "annotator.system.txt"


# ---------------------------------------------------------------- compare

@pytest.fixture
def mixed(tmp_path, dataset, targets):
    """a: matches U3 and I4, nothing on benign. b: wrong category on U3,
    invalid on I4, a finding on the benign edit."""
    u3, i4 = targets["U3-BRK-04-seed-retry"], targets["I4-BRK-04-moving"]
    bn = targets["benign-BRK-04-title"]
    (u3_loc, u3_field), (i4_loc, i4_field) = at(u3), at(i4)
    runs = annotate(tmp_path, dataset, {
        "a": {u3.case_id: {"findings": [finding("contradiction", ("TS-BRK-04", "AT-BRK-04-ROOT")),
                                        finding("unsupported", u3_loc, u3_field)]},
              i4.case_id: {"findings": [finding("infeasible", i4_loc, i4_field)]}},
        "b": {u3.case_id: {"findings": [finding("contradiction", u3_loc, u3_field)]},
              i4.case_id: "not json",
              bn.case_id: {"findings": [finding("unsupported", ("TS-BRK-04", "AT-BRK-04-B1"))]}},
    })
    return runs, u3, i4, bn


def by_id(rows):
    return {r["case_id"]: r for r in rows}


def test_compare_rates_each_case(dataset, mixed):
    runs, u3, i4, bn = mixed
    rows, summary = compare(dataset, select(dataset), runs, {})
    r = by_id(rows)
    assert r[u3.case_id]["status"] == "disagree"
    assert (r[u3.case_id]["models"]["a"]["rating"], r[u3.case_id]["models"]["a"]["finding"]) \
        == ("unsupported", 1)
    assert r[u3.case_id]["models"]["b"]["rating"] == "contradiction"
    assert r[u3.case_id]["models_matched"] == 1
    assert r[i4.case_id]["status"] == "invalid"
    assert r[i4.case_id]["models"]["b"]["valid"] is False
    assert r[bn.case_id]["status"] == "disagree"
    assert r[bn.case_id]["models"]["a"] | {"rating": "none", "matched": True} \
        == r[bn.case_id]["models"]["a"]
    assert r[bn.case_id]["models"]["b"]["rating"] == "unsupported"
    assert summary["status"] == {"agree": 0, "disagree": 2, "both_disagree": 0, "invalid": 1}
    assert summary["per_model"]["a"]["agreement"] == 1.0
    assert summary["per_model"]["b"] | {"valid": 2, "invalid": 1, "matched": 0} \
        == summary["per_model"]["b"]
    between = summary["between_models"]
    assert between["n"] == 2 and between["excluded_invalid"] == 1
    assert between["match_table"] == {"both_matched": 0, "only_a": 2, "only_b": 0,
                                      "neither": 0}
    assert between["raw_agreement"] == 0.0
    assert summary["review"]["pending"] == sorted([u3.case_id, i4.case_id, bn.case_id])
    assert summary["annotators"]["b"]["model"] == "fake-b"


def test_a_finding_elsewhere_does_not_matter(tmp_path, dataset, targets):
    u3, bn = targets["U3-BRK-04-seed-retry"], targets["benign-BRK-04-title"]
    loc, field = at(u3)
    other = finding("unsupported", ("TS-BRK-01", "AT-BRK-01-B1"))
    runs = annotate(tmp_path, dataset, {
        name: {u3.case_id: {"findings": [other, finding("unsupported", loc, field)]},
               bn.case_id: {"findings": [other]}} for name in ("a", "b")})
    rows, _ = compare(dataset, [u3, bn], runs, {})
    assert [r["status"] for r in rows] == ["agree", "agree"]


def test_both_disagree_needs_evidence_to_keep(tmp_path, dataset, targets):
    u3 = targets["U3-BRK-04-seed-retry"]
    runs = annotate(tmp_path, dataset, {"a": {}, "b": {}})
    rows, _ = compare(dataset, [u3], runs, {})
    assert rows[0]["status"] == "both_disagree"
    with pytest.raises(CrosscheckError, match="needs evidence"):
        compare(dataset, [u3], runs, {u3.case_id: {"decision": "keep", "reason": "r"}})
    bad = [{"document": "item_definition", "object_id": "COMP-EBCM",
            "field": "diagnostic_programming.security_access_retry_policy",
            "quote": "Unlimited", "relation": "quote"}]
    with pytest.raises(CrosscheckError, match="does not resolve"):
        compare(dataset, [u3], runs,
                {u3.case_id: {"decision": "keep", "reason": "r", "evidence": bad}})
    good = [dict(bad[0], quote="Not specified")]
    rows, summary = compare(dataset, [u3], runs, {
        u3.case_id: {"decision": "keep", "reason": "the retry policy is not specified",
                     "evidence": good}})
    assert rows[0]["decision"]["decision"] == "keep"
    assert summary["review"]["complete"] is True
    assert summary["review"]["both_disagree"]["keep"] == 1
    assert summary["review"]["by_models_matched"]["0"]["keep"] == 1


@pytest.mark.parametrize("decision, message", [
    ({"decision": "remove", "reason": "r"}, "must be one of"),
    ({"decision": "drop", "reason": " "}, "reason is required"),
])
def test_bad_decisions(dataset, mixed, decision, message):
    runs, u3, *_ = mixed
    with pytest.raises(CrosscheckError, match=message):
        compare(dataset, select(dataset), runs, {u3.case_id: decision})


def test_decisions_only_for_cases_that_need_one(tmp_path, dataset, targets):
    u3 = targets["U3-BRK-04-seed-retry"]
    loc, field = at(u3)
    runs = annotate(tmp_path, dataset, {
        n: {u3.case_id: {"findings": [finding("unsupported", loc, field)]}} for n in "ab"})
    with pytest.raises(CrosscheckError, match="no decision"):
        compare(dataset, [u3], runs, {u3.case_id: {"decision": "drop", "reason": "r"}})
    with pytest.raises(CrosscheckError, match="not a cross-checked case"):
        compare(dataset, [u3], runs, {"c-000000": {"decision": "drop", "reason": "r"}})


def test_decisions_are_counted(dataset, mixed):
    runs, u3, i4, bn = mixed
    _, summary = compare(dataset, select(dataset), runs, {
        u3.case_id: {"decision": "keep", "reason": "a matched; b chose the wrong category"},
        i4.case_id: {"decision": "change", "reason": "location moved to the parent"},
        bn.case_id: {"decision": "drop", "reason": "the rewording changes the meaning"}})
    rv = summary["review"]
    assert rv["complete"] and rv["decisions"] == {"keep": 1, "change": 1, "drop": 1,
                                                  "pending": 0, "agreed": 0}
    assert rv["by_models_matched"]["1"] == {"keep": 1, "change": 1, "drop": 1, "pending": 0,
                                            "agreed": 0}
    assert rv["invalid"]["change"] == 1


def test_runs_must_fit_the_dataset(tmp_path, dataset, targets):
    runs = annotate(tmp_path, dataset, {"a": {}, "b": {}})
    t = list(targets.values())
    config = runs["b"] / "config.json"
    data = json.loads(config.read_text())
    data["model_config_resolved"]["model"] = "fake-a"
    config.write_text(json.dumps(data))
    with pytest.raises(CrosscheckError, match="same model"):
        compare(dataset, t, runs, {})
    data["model_config_resolved"]["model"] = "fake-b"
    data["prompt"]["sha256"] = "0" * 64
    config.write_text(json.dumps(data))
    with pytest.raises(CrosscheckError, match="not the annotator prompt"):
        compare(dataset, t, runs, {})
    data["prompt"] = json.loads((runs["a"] / "config.json").read_text())["prompt"]
    key = next(k for k in data["input_hashes"] if k.endswith("tara.json"))
    data["input_hashes"][key] = "0" * 64
    config.write_text(json.dumps(data))
    with pytest.raises(CrosscheckError, match="differs from the dataset"):
        compare(dataset, t, runs, {})
    data["reviewer"] = "llm_a"
    config.write_text(json.dumps(data))
    with pytest.raises(CrosscheckError, match="not an annotator run"):
        compare(dataset, t, runs, {})


def test_runs_must_use_the_same_settings(tmp_path, dataset, targets):
    runs = annotate(tmp_path, dataset, {"a": {}, "b": {}})
    config = runs["b"] / "config.json"
    data = json.loads(config.read_text())
    data["model_config_resolved"]["max_tokens"] = 8192
    config.write_text(json.dumps(data))
    with pytest.raises(CrosscheckError, match="different settings"):
        compare(dataset, list(targets.values()), runs, {})


def test_cli_compare_writes_rows_and_summary(tmp_path, dataset, mixed, capsys):
    runs, u3, *_ = mixed
    decisions = tmp_path / "decisions.json"
    decisions.write_text(json.dumps({"decisions": {u3.case_id: {
        "decision": "keep", "reason": "b chose the wrong category"}}}))
    assert load_decisions(decisions)[u3.case_id]["decision"] == "keep"
    out = tmp_path / "xc"
    assert main(["compare", "--dataset", str(dataset), "--run", f"a={runs['a']}",
                 "--run", f"b={runs['b']}", "--decisions", str(decisions),
                 "--out", str(out)]) == 0
    rows = [json.loads(x) for x in (out / "crosscheck.jsonl").read_text().splitlines()]
    assert len(rows) == 3 and sum(r["decision"] is not None for r in rows) == 1
    summary = json.loads((out / "summary.json").read_text())
    assert summary["review"]["needed"] == 3 and len(summary["review"]["pending"]) == 2
    assert "2 of 3 decisions pending" in capsys.readouterr().err


# ---------------------------------------------------------------- statistics

def test_kappa_and_ac1_by_hand():
    pairs = [("contradiction", "contradiction"), ("contradiction", "unsupported"),
             ("unsupported", "unsupported"), ("none", "none")]
    assert raw_agreement(pairs) == 0.75
    assert cohen_kappa(pairs) == pytest.approx((0.75 - 5 / 16) / (1 - 5 / 16))
    assert gwet_ac1(pairs) == pytest.approx((0.75 - 0.65625 / 3) / (1 - 0.65625 / 3))


def test_kappa_is_undefined_when_both_always_say_the_same():
    pairs = [("none", "none")] * 5
    assert cohen_kappa(pairs) is None and gwet_ac1(pairs) == 1.0
    assert cohen_kappa([]) is None and gwet_ac1([]) is None
    with pytest.raises(ValueError):
        raw_agreement([("none", "other")])


# ---------------------------------------------------------------- manifest

def all_decided(tmp_path, mixed) -> Path:
    _, *cases = mixed
    path = tmp_path / "decisions.json"
    path.write_text(json.dumps({"decisions": {
        t.case_id: {"decision": "keep", "reason": "r"} for t in cases}}))
    return path


def test_the_manifest_records_the_summary(tmp_path, repo, dataset, mixed):
    runs, *_ = mixed
    rel = Path("verification/build/test-crosscheck") / tmp_path.name / "summary.json"
    out = repo / rel.parent
    # The configuration of the cross-checked build, so the case IDs agree.
    data = json.loads((dataset.parent / "cfg.json").read_text())
    data["crosscheck"] = rel.as_posix()
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps(data))
    other = json.loads(V1.read_text())
    other["crosscheck"] = rel.as_posix()
    other_cfg = tmp_path / "other.json"
    other_cfg.write_text(json.dumps(other))
    args = ["compare", "--dataset", str(dataset), "--run", f"a={runs['a']}",
            "--run", f"b={runs['b']}", "--out", str(out)]
    try:
        assert main(args) == 0
        with pytest.raises(DatasetError, match="pending decisions"):
            run_config(repo=repo, config=load_config(cfg), out=tmp_path / "ds0")
        assert main([*args, "--decisions", str(all_decided(tmp_path, mixed))]) == 0
        m = run_config(repo=repo, config=load_config(cfg), out=tmp_path / "ds")
        assert m["crosscheck"]["file"] == rel.as_posix()
        assert m["crosscheck"]["summary"]["cases"] == 3
        assert len(m["crosscheck"]["sha256"]) == 64
        with pytest.raises(DatasetError, match="does not cover this build"):
            run_config(repo=repo, config=load_config(other_cfg), out=tmp_path / "ds1")
    finally:
        shutil.rmtree(out, ignore_errors=True)


def test_config_rejects_a_bad_crosscheck_path(tmp_path):
    data = json.loads(V1.read_text())
    data["crosscheck"] = "../summary.json"
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps(data))
    with pytest.raises(ConfigError, match="crosscheck must be a repository-relative file"):
        load_config(cfg)


def test_no_crosscheck_key_without_the_config(dataset):
    assert "crosscheck" not in json.loads((dataset / "manifest.json").read_text())


# ---------------------------------------------------------------- review fixes

def test_resume_keeps_an_invalid_answer(tmp_path, dataset, targets):
    u3 = targets["U3-BRK-04-seed-retry"]
    runs = annotate(tmp_path, dataset, {"a": {u3.case_id: ["not json", {"findings": []}]}})
    assert main(["annotate", "--bundle", str(tmp_path / "bundle"), "--config",
                 str(tmp_path / "a.json"), "--run-id", "a", "--runs-dir",
                 str(tmp_path / "runs"), "--resume"]) == 0
    status = json.loads((runs["a"] / "cases" / u3.case_id / "status.json").read_text())
    assert status["status"] == "invalid_output" and status["model_calls"] == 1


def test_a_dropped_finding_makes_the_answer_invalid(tmp_path, dataset, targets):
    u3 = targets["U3-BRK-04-seed-retry"]
    loc, field = at(u3)
    broken = dict(finding("unsupported", loc, field), evidence=[])
    other = finding("contradiction", ("TS-BRK-01", "AT-BRK-01-B1"))
    runs = annotate(tmp_path, dataset, {"a": {u3.case_id: {"findings": [other, broken]}},
                                        "b": {}})
    (row,) = compare(dataset, [u3], runs, {})[0]
    assert row["models"]["a"]["valid"] is False
    assert row["models"]["a"]["dropped_findings"] == 1 and row["status"] == "invalid"


def test_compare_needs_two_runs(tmp_path, dataset, targets):
    runs = annotate(tmp_path, dataset, {"a": {}})
    with pytest.raises(CrosscheckError, match="needs 2 annotator runs"):
        compare(dataset, list(targets.values()), runs, {})


def test_a_missing_decisions_file_is_an_error(tmp_path, dataset, mixed, capsys):
    runs, *_ = mixed
    assert main(["compare", "--dataset", str(dataset), "--run", f"a={runs['a']}",
                 "--run", f"b={runs['b']}", "--decisions", str(tmp_path / "nope.json"),
                 "--out", str(tmp_path / "xc")]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_a_real_model_run_needs_runtime_info(tmp_path, dataset, targets):
    runs = annotate(tmp_path, dataset, {"a": {}, "b": {}})
    config = runs["a"] / "config.json"
    data = json.loads(config.read_text())
    data["model_config_resolved"]["backend"] = "openai"
    config.write_text(json.dumps(data))
    with pytest.raises(CrosscheckError, match="runtime-info"):
        compare(dataset, list(targets.values()), runs, {})


def test_evidence_is_checked_on_every_decision(dataset, mixed):
    runs, u3, *_ = mixed
    bad = [{"document": "tara", "object_id": "AT-BRK-04-B1", "field": "technical_detail",
            "quote": "no such text anywhere", "relation": "quote"}]
    with pytest.raises(CrosscheckError, match="does not resolve"):
        compare(dataset, select(dataset), runs,
                {u3.case_id: {"decision": "change", "reason": "r", "evidence": bad}})


def test_agreed_cases_count_by_models_matched(tmp_path, dataset, targets):
    u3 = targets["U3-BRK-04-seed-retry"]
    loc, field = at(u3)
    runs = annotate(tmp_path, dataset, {
        n: {u3.case_id: {"findings": [finding("unsupported", loc, field)]}} for n in "ab"})
    _, summary = compare(dataset, [u3], runs, {})
    assert summary["review"]["by_models_matched"]["2"]["agreed"] == 1


def test_a_nested_scenario_reference_is_not_the_object():
    tara = {"threat_scenarios_and_attack_trees": [{"threat_scenario_id": "TS-1",
            "attack_tree": {"node_id": "AT-1", "ref": {"threat_scenario_id": "TS-2"}}}]}
    assert object_of(tara, "/threat_scenarios_and_attack_trees/0/attack_tree/ref") == "AT-1"


def test_evaluation_refuses_an_annotator_run(tmp_path, dataset):
    runs = annotate(tmp_path, dataset, {"a": {}})
    with pytest.raises(EvaluationError, match="annotator, not a reviewer"):
        load_run(runs["a"])
    assert load_run(runs["a"], annotator=True)["config"]["reviewer"] == "annotator"
