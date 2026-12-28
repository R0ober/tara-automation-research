"""Test can be staged once per configuration (split_ledger.py, stage_test.py,
stage_d.py --test-config, report_d.py --test-config). "test" here is always a copy
of v1 dev cases; the real test split is not read."""

import json
import shutil
import sys
from pathlib import Path

import pytest

from tara_verification.review.llm import reviewer_b_scoped as bs
from tara_verification.review.llm import reviewer_d as rd
from tara_verification.review.llm import split_ledger as sl

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments/decomposed"))

import report_d as rp  # noqa: E402
import stage_d as sd  # noqa: E402
import stage_test as st  # noqa: E402

V1 = ROOT / "datasets/v1"
CASES = ["c-22c335", "c-de5c78", "c-f5314d"]
D4096, D8192 = (ROOT / "configs" / f"minerva-qwen3.6-35b-a3b-d{x}.json" for x in ("", "-b8192"))
RUNS = ["q-feas", "q-claim", "q-rat", "q-ctl"]


@pytest.fixture
def ds(tmp_path, monkeypatch):
    root = tmp_path / "data"
    for cid in CASES:
        shutil.copytree(V1 / "dev/cases" / cid, root / "test/cases" / cid)
        (root / "labels").mkdir(exist_ok=True)
        shutil.copy2(V1 / "labels" / f"{cid}.json", root / "labels")
    (root / "manifest.json").write_text("{}")
    monkeypatch.setattr(sd, "test_problems", lambda *a: [])
    return root


def read(path):
    return json.loads(Path(path).read_text("utf-8"))


def test_a_configuration_is_registered_once(tmp_path):
    ledger = tmp_path / "l.json"
    sl.register_test("T2", ["a", "b"], ledger)
    sl.register_test("T2", ["a", "b"], ledger)  # nothing planned yet: a crash can be repaired
    for name, ids in (("T2", ["c"]), ("T1", ["a"]), ("T4", ["x"]), ("T1", []), ("T1", ["x", "x"])):
        with pytest.raises(sl.LedgerError):
            sl.register_test(name, ids, ledger)
    sl.check_test_run("T2", "a", ledger)
    sl.record_test_run("T2", "a", ledger)
    with pytest.raises(sl.LedgerError, match="used up"):
        sl.check_test_run("T2", "a", ledger)
    with pytest.raises(sl.LedgerError, match="used up"):
        sl.register_test("T2", ["a", "b"], ledger)
    for name, run in (("T2", "c"), ("T1", "b")):
        with pytest.raises(sl.LedgerError, match="not registered"):
            sl.check_test_run(name, run, ledger)
    assert [(e["config"], e["run_ids"], e["planned"]) for e in read(ledger)] == [
        ("T2", ["a", "b"], ["a"])]


def t3(tmp_path, ds, **kw):
    args = {"bundle_id": "b", "model": "qwen3.6-35b-a3b", "config": D8192,
            "runs": {r: ds for r in RUNS}, "run_configs": {"q-feas": D4096}, "checkers": {},
            "run_checkers": {"q-feas": {"feasibility": "v3"}, "q-claim": {"claim": "v2"},
                             "q-rat": {"rationale": "v1"}, "q-ctl": {"control": "v1"}},
            "out": tmp_path / "bundle", "runs_dir": tmp_path / "runs", "look_runs": ["q-b"],
            "ledger": tmp_path / "looks.json", "test_ledger": tmp_path / "l.json",
            "test_config": "T3"}
    return sd.build(**{**args, **kw})


def test_t3_is_staged_once_and_only_as_frozen(tmp_path, ds, monkeypatch):
    v2 = {"q-feas": {"feasibility": "v2"}, "q-claim": {"claim": "v2"},
          "q-rat": {"rationale": "v1"}, "q-ctl": {"control": "v1"}}
    for change in ({"test_config": "T2"}, {"run_checkers": v2}, {"run_configs": {}},
                   {"shard": "1/2"}, {"holdout_look": 3}):
        with pytest.raises(sd.StageError):
            t3(tmp_path, ds, **change)
    monkeypatch.setattr(sd, "test_problems", lambda *a: ["not frozen"])
    with pytest.raises(sd.StageError, match="not frozen"):
        t3(tmp_path, ds)
    assert not (tmp_path / "l.json").exists() and not (tmp_path / "runs").exists()
    monkeypatch.setattr(sd, "test_problems", lambda *a: [])
    t3(tmp_path, ds)
    entry, = read(tmp_path / "l.json")
    assert (entry["config"], entry["run_ids"], entry["planned"]) == ("T3", [*RUNS, "q-b"], RUNS)
    config = read(tmp_path / "runs/q-feas/config.json")
    assert (config["test_config"], config["dataset"]["split"]) == ("T3", "test")
    assert sd.stage.bundle_problems(tmp_path / "bundle") == []
    shutil.rmtree(tmp_path / "runs")
    with pytest.raises(sd.ReviewerError, match="used up"):
        t3(tmp_path, ds)
    assert not (tmp_path / "looks.json").exists()


def test_shards_of_a_planned_test_run_need_no_new_entry(tmp_path, ds):
    t3(tmp_path, ds)
    before = (tmp_path / "l.json").read_text()
    run = t3(tmp_path, ds, test_config=None, reuse_plans=True, look_runs=[], checkers={},
             run_checkers=None, shard="1/2")
    assert run["shard"] == "1/2" and (tmp_path / "l.json").read_text() == before


def test_the_split_does_not_change_the_requests(tmp_path, ds):
    t3(tmp_path, ds)
    rd.plan_run(split_dir=V1 / "dev", config_path=D4096, run_dir=tmp_path / "dev",
                checkers={"feasibility": "v3"}, case_ids=CASES, ledger=tmp_path / "x.json")
    a, b = read(tmp_path / "dev/requests.json"), read(tmp_path / "runs/q-feas/requests.json")
    assert a["requests"] == b["requests"]
    assert "test_config" not in read(tmp_path / "dev/config.json")


def test_reviewer_guards(tmp_path, ds):
    ledger = tmp_path / "l.json"
    kw = {"config_path": D4096, "checkers": {"feasibility": "v3"}, "run_dir": tmp_path / "r",
          "ledger": tmp_path / "x.json", "test_ledger": ledger}
    with pytest.raises(sl.LedgerError, match="not registered"):
        rd.plan_run(split_dir=ds / "test", test_config="T3", **kw)
    with pytest.raises(rd.DecomposedError, match="is not a test split"):
        rd.plan_run(split_dir=V1 / "dev", test_config="T3", **kw)
    sl.register_test("T3", ["r", "b"], ledger)
    with pytest.raises(rd.DecomposedError, match="test split needs"):
        rd.plan_run(split_dir=ds / "test", test_config="T3", holdout_look=3, **kw)
    with pytest.raises(bs.VerifierError, match="test split needs"):
        bs.check_split(ds / "test", None, "b", None, ledger)
    with pytest.raises(bs.VerifierError, match="is not a test split"):
        bs.check_split(V1 / "dev", None, "b", "T3", ledger)
    with pytest.raises(sl.LedgerError, match="not registered"):
        bs.check_split(ds / "test", None, "c", "T3", ledger)
    bs.check_split(ds / "test", None, "b", "T3", ledger)
    sl.record_test_run("T3", "b", ledger)
    with pytest.raises(sl.LedgerError, match="used up"):
        bs.check_split(ds / "test", None, "b", "T3", ledger)


def test_t1_runs_once_and_its_report_shows_totals_only(tmp_path, ds, capsys):
    ledger = tmp_path / "l.json"
    kw = {"dataset": ds, "runs_dir": tmp_path / "runs", "ledger": ledger}
    st.rules("rules-t", **kw)
    with pytest.raises(sd.StageError, match="exists"):
        st.rules("rules-t", **kw)
    with pytest.raises(sl.LedgerError, match="used up"):
        st.rules("rules-u", **kw)
    args = ["--dataset", str(ds), "--run", str(tmp_path / "runs/rules-t")]
    capsys.readouterr()
    for extra in ([], ["--test-config", "T3"], ["--test-config", "T1", "--out", "f.json"]):
        assert rp.main([*args, *extra], test_ledger=ledger) == 2
    capsys.readouterr()
    assert rp.main([*args, "--test-config", "T1"], test_ledger=ledger) == 0
    out = capsys.readouterr()
    numbers = json.loads(out.out)
    assert numbers["cases"] == 3 and "precision_without_clean_cases" in numbers
    for word in ("c-", "AT-", "CSR-", "TS-"):
        assert word not in out.out + out.err
    (ds / "labels/c-f5314d.json").unlink()
    assert rp.main([*args, "--test-config", "T1"], test_ledger=ledger) == 2
    assert "c-f5314d" not in capsys.readouterr().err


def test_a_report_needs_registered_runs(tmp_path):
    ledger = tmp_path / "l.json"
    for name, run in (("T1", "rules"), ("T3", "b")):
        sl.register_test(name, [run], ledger)
        sl.record_test_run(name, run, ledger)
    ok = {"run_id": "h", "llm_run_id": "b", "rules_run_id": "rules"}
    rp.check_test_report(ok, [{"run_id": "b"}], "T3", ledger)
    for config, models, name in (({**ok, "llm_run_id": "x"}, [], "T3"),
                                 ({**ok, "rules_run_id": "x"}, [], "T3"),
                                 (ok, [{"run_id": "x"}], "T3"), (ok, [], "T2"), (ok, [], None)):
        with pytest.raises(rp.ReportError):
            rp.check_test_report(config, models, name, ledger)


def test_t2_calls_the_frozen_staging_unchanged(tmp_path, ds, monkeypatch):
    calls, ledger = [], tmp_path / "l.json"
    monkeypatch.setattr(st.stage, "stage", lambda **kw: calls.append(kw) or {"run_id": "x"})
    kw = {"dataset": ds, "out": tmp_path / "o", "ledger": ledger}
    source = tmp_path / "src"
    source.mkdir()
    (source / "config.json").write_text(json.dumps(
        {"postfilter": {"source_run_id": "a", "filters": ["F1", "F3a"]}}))
    with pytest.raises(sl.LedgerError, match="not registered"):
        st.gemma_b("b", "a", source, **kw)
    st.gemma_a("a", "b", **kw)
    with pytest.raises(sl.LedgerError, match="used up"):
        st.gemma_a("a", "b", **kw)
    with pytest.raises(sd.StageError, match="after F1 and F3a"):
        st.gemma_b("b", "other", source, **kw)
    st.gemma_b("b", "a", source, **kw)
    with pytest.raises(sl.LedgerError, match="used up"):
        st.gemma_b("b", "a", source, **kw)
    assert [(c["split_name"], c["prompt_version"], c["config"].name, c["source_run"])
            for c in calls] == [("test", "v1", "minerva-gemma3-27b.json", None),
                                ("test", "v2", "minerva-gemma3-27b-b.json", source)]


def test_the_real_ledger_names_only_known_configurations():
    found = [e["config"] for e in sl.entries(sl.DEFAULT_TEST_LEDGER)]
    assert len(set(found)) == len(found) and set(found) <= set(sl.TEST_CONFIGS)
