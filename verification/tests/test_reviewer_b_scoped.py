"""Combining checker runs of reviewer D, and reviewer B with a scoped input (b3).
No network: answers come from a fake client."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from tara_verification.review import hybrid
from tara_verification.review.llm import reviewer_b, reviewer_d as rd
from tara_verification.review.llm import reviewer_b_scoped as bs
from tara_verification.review.llm.client import Completion
from tara_verification.review.llm.combine import (CombineError, combine_runs, overlap_drops)
from tara_verification.review.llm.postfilter import run_postfilter
from tara_verification.review.rules.__main__ import main as rules_main

ROOT = Path(__file__).resolve().parents[1]
SPLIT = ROOT / "datasets/v1/dev"
D4 = ROOT / "configs/minerva-qwen3.6-35b-a3b-d.json"
D8 = ROOT / "configs/minerva-qwen3.6-35b-a3b-d-b8192.json"
B = ROOT / "configs/minerva-qwen3.8-27b-b.json"
MARK = json.loads(B.read_text())["request_extra"]["reasoning_budget_message"]
# An I4 step, a C7 rating, a C8 requirement, and the clean case.
CASES = ["c-f5314d", "c-066e6a", "c-57baa8", "c-22c335"]
STEP = "plugs a bespoke adapter into the OBD-II diagnostic connector"
ACCESS = {"document": "item_definition", "object_id": "COMP-BPSU",
          "field": "physical_access.required_access",
          "quote": "Cabin access and physical access to the BPSU board", "relation": "quote"}


def read(path):
    return json.loads(Path(path).read_text("utf-8"))


def quote(object_id, field, text):
    return {"document": "tara", "object_id": object_id, "field": field, "quote": text,
            "relation": "quote"}


def reply(field, *evidence):
    return json.dumps({"analysis": "x", "findings": [
        {"field": field, "claim": f"claim on {field}", "evidence": list(evidence)}]})


FOUND = {
    "feasibility": (STEP, reply("technical_detail", quote("AT-BRK-01-B4", "technical_detail",
                                                          STEP), ACCESS)),
    "claim": (STEP, reply("technical_detail", quote("AT-BRK-01-B4", "technical_detail", STEP))),
    "rationale": ('"label": "Layman"\n    },\n    "knowledge_of_item"', reply(
        "specialist_expertise", quote("AT-BRK-01-B3", "scoring_basis", "proficient personnel"))),
    "control": ("freshness counter to the pedal", reply(
        "description", quote("CG-BRK-01", "description", "Protect pedal zero-point"))),
}


class Client:
    def __init__(self, answer, reasoning=""):
        self.answer, self.reasoning, self.calls = answer, reasoning, []

    def complete(self, messages, *, case_id=None, **params):
        self.calls.append((messages, params))
        content = self.answer(messages)
        raw = {"choices": [{"message": {"content": content, "reasoning_content": self.reasoning},
                            "finish_reason": "stop"}]}
        return Completion(content=content, raw=raw, latency_s=2.0, usage={
            "prompt_tokens": sum(len(m["content"]) for m in messages) // 3,
            "completion_tokens": 50})


def answer(run, config, client, out, **kw):
    return rd.answer_requests(requests_file=run / "requests.json", answers=out, client=client,
                              config_sha256=hashlib.sha256(config.read_bytes()).hexdigest(), **kw)


@pytest.fixture(scope="module")
def checker_runs(tmp_path_factory):
    """One run per checker, with their own prompt versions and budgets."""
    root = tmp_path_factory.mktemp("checkers")
    runs = {}
    for name, version, config in (("control", "v1", D8), ("claim", "v2", D8),
                                  ("feasibility", "v3", D4), ("rationale", "v1", D8)):
        run = root / name
        rd.plan_run(split_dir=SPLIT, config_path=config, run_dir=run, checkers={name: version},
                    case_ids=CASES, ledger=root / "ledger.json")
        text, found = FOUND[name]

        def say(messages, text=text, found=found):
            obj = messages[1]["content"].split("=== TARA CONTEXT")[0]
            return found if text in obj else '{"analysis": "x", "findings": []}'
        assert answer(run, config, Client(say), root / f"{name}-answers") == 0
        s = rd.assemble_run(run_dir=run, answers=[root / f"{name}-answers"])
        assert s["findings"] == 1, name
        runs[name] = run
    return runs


def combine(runs, tmp_path, overlap="both", run_id=None):
    run_id = run_id or f"all-{overlap}"
    combine_runs(runs=list(runs.values()), overlap=overlap, run_id=run_id, runs_dir=tmp_path)
    return tmp_path / run_id


# ---------------------------------------------------------------- combine

def f(category, field="technical_detail", object_id="A"):
    return {"category": category, "location": {"scenario_id": "S", "object_id": object_id,
                                               "field": field}}


def test_overlap_needs_the_same_object_and_field():
    found = [f("infeasible"), f("unsupported"), f("unsupported", "title"),
             f("unsupported", object_id="B"), f("contradiction")]
    assert overlap_drops(found, "infeasible") == [1]
    assert overlap_drops(found, "unsupported") == [0]
    assert overlap_drops(found, "both") == []
    assert overlap_drops([f("infeasible", "a.0.b"), f("unsupported", "a.b")], "infeasible") == [1]
    with pytest.raises(CombineError):
        overlap_drops(found, "neither")


@pytest.mark.parametrize("overlap, categories", [
    ("infeasible", ["infeasible"]), ("unsupported", ["unsupported"]),
    ("both", ["infeasible", "unsupported"])])
def test_combined_run(checker_runs, tmp_path, overlap, categories):
    run = combine(checker_runs, tmp_path, overlap)
    found = {c: read(run / "cases" / c / "findings.json")["findings"] for c in CASES}
    assert [x["category"] for x in found["c-f5314d"]] == categories
    assert [x["location"]["field"] for x in found["c-066e6a"]] == [
        "attack_potential.specialist_expertise.label"]
    assert found["c-57baa8"][0]["location"]["object_id"] == "CSR-BRK-01.2"
    assert found["c-22c335"] == []
    config, summary = read(run / "config.json"), read(run / "summary.json")
    assert list(config["prompts"]) == list(rd.CHECKERS)  # the order of the checkers
    assert len({p["model_config_sha256"] for p in config["prompts"].values()}) == 2
    assert {p.name for p in (run / "prompt").iterdir()} == {
        "reviewer_d.feasibility.v3.system.txt", "reviewer_d.claim.v2.system.txt",
        "reviewer_d.rationale.v1.system.txt", "reviewer_d.control.v1.system.txt"}
    removed = read(run / "combine.json")["removed"]
    assert summary["overlap_removed"] == sum(map(len, removed.values())) == 2 - len(categories)
    parts = [read(r / "summary.json") for r in checker_runs.values()]
    assert summary["model_calls"] == sum(p["model_calls"] for p in parts)
    assert summary["requests"]["distinct"] == sum(p["requests"]["distinct"] for p in parts)


def test_runs_that_do_not_belong_together_are_refused(checker_runs, tmp_path):
    def refuse(runs, match):
        with pytest.raises(CombineError, match=match):
            combine_runs(runs=runs, overlap="both", run_id="x", runs_dir=tmp_path)
        assert not (tmp_path / "x").exists()
    claim, control = checker_runs["claim"], checker_runs["control"]
    refuse([claim, claim], "in two runs")
    refuse([], "no run")
    other = tmp_path / "other"
    shutil.copytree(control, other)
    config = read(other / "config.json")
    (other / "config.json").write_text(json.dumps({**config, "cases": CASES[:2]}))
    refuse([claim, other], "differ in cases")
    (other / "config.json").write_text(json.dumps({**config, "reviewer": "rules"}))
    refuse([claim, other], "not a run of a checker")


# ---------------------------------------------------------------- reviewer B: plan

def plan(source, tmp_path, run_id="b", **kw):
    r = bs.plan_run(source=source, split_dir=kw.pop("split_dir", SPLIT), config_path=B,
                    run_dir=tmp_path / run_id, **kw)
    return tmp_path / run_id, r


def test_request_holds_the_checkers_view_and_both_documents(checker_runs, tmp_path):
    run, r = plan(combine(checker_runs, tmp_path), tmp_path)
    assert r["requests"] == {"units": 4, "distinct": 4, "cache_hits": 0}
    assert r["prompt"]["version"] == "b3" and r["source_run"]["overlap"] == "both"
    rows = read(run / "plan.json")
    requests = {q["key"]: q for q in read(run / "requests.json")["requests"]}
    docs = SPLIT / "cases/c-f5314d"
    checker = {q["key"]: q for name in rd.CHECKERS
               for q in read(checker_runs[name] / "requests.json")["requests"]}
    units = {(u["checker"], cid, u["object_id"]): u["key"] for name in rd.CHECKERS
             for cid, us in read(checker_runs[name] / "plan.json").items() for u in us}
    for cid, name, oid in (("c-f5314d", "feasibility", "AT-BRK-01-B4"),
                           ("c-066e6a", "rationale", "AT-BRK-01-B3"),
                           ("c-57baa8", "control", "CSR-BRK-01.2")):
        q = requests[rows[cid][0]["key"]]
        text = q["messages"][1]["content"]
        assert [line for line in text.splitlines() if line.startswith("=== ")] == [
            "=== ITEM DEFINITION ===", "=== FUNCTIONAL SPECIFICATION ===",
            "=== TARA EXCERPT: OBJECT OF THE FINDING ===", "=== TARA EXCERPT: CONTEXT ===",
            "=== FINDING TO CHECK ==="]
        assert (docs / "item-definition.json").read_text().rstrip() in text
        assert (docs / "functional-specification.txt").read_text().rstrip() in text
        seen = checker[units[(name, cid, oid)]]["messages"][1]["content"]
        obj = seen.split("=== OBJECT TO CHECK ===\n")[1].split("\n\n=== ")[0]
        assert obj in text
        shown = json.loads(text.split("=== FINDING TO CHECK ===\n")[1])
        assert shown["location"] == rows[cid][0]["finding"]["location"]
        assert shown["evidence"][0]["automatic_check"] == "found at the cited place"
        assert q["params"]["reasoning_budget_tokens"] == 4096
        assert cid not in json.dumps(q)
        # Another scenario of the TARA is not shown.
        assert "AT-BRK-03-B1" not in text.split("=== TARA EXCERPT")[1]


def test_equal_findings_share_a_request(checker_runs, tmp_path):
    source = combine(checker_runs, tmp_path)
    # The same finding on the same baseline object in two cases.
    x = {"category": "unsupported", "claim": "c", "location": {
        "scenario_id": "TS-BRK-04", "object_id": "AT-BRK-04-B1", "field": "technical_detail"},
        "evidence": [quote("AT-BRK-04-B1", "technical_detail", "x")]}
    for cid in ("c-22c335", "c-57baa8"):
        d = source / "cases" / cid
        (d / "findings.json").write_text(json.dumps({"findings": [x]}))
        (d / "evidence.json").write_text(json.dumps({"findings": [{"evidence": []}]}))
    _, r = plan(source, tmp_path)
    assert r["requests"]["cache_hits"] == 1


def test_guards(checker_runs, tmp_path):
    source = combine(checker_runs, tmp_path)
    with pytest.raises(bs.VerifierError, match="test split"):
        plan(source, tmp_path, split_dir=tmp_path / "x/test")
    holdout = tmp_path / "ds/holdout/dev"
    for cid in CASES:
        shutil.copytree(SPLIT / "cases" / cid, holdout / "cases" / cid)
    with pytest.raises(bs.VerifierError, match="no holdout look"):
        plan(source, tmp_path, split_dir=holdout)
    config = read(source / "config.json")
    (source / "config.json").write_text(json.dumps({**config, "holdout_look": 2}))
    assert plan(source, tmp_path, split_dir=holdout)[1]["holdout_look"] == 2
    with pytest.raises(bs.VerifierError, match="exists"):
        plan(source, tmp_path)
    with pytest.raises(bs.VerifierError, match="unknown scoped prompt"):
        plan(source, tmp_path, "b9", prompt_version="b2")
    # The prompts of step 10 stay as they were.
    assert list(reviewer_b.PROMPT_VERSIONS) == ["v1", "v2"]


# ---------------------------------------------------------------- reviewer B: decide

def verdict(decision, category="infeasible", evidence=(ACCESS,)):
    return json.dumps({"analysis": "x", "category": category, "evidence": list(evidence),
                       "decision": decision})


def shown_finding(messages):
    return json.loads(messages[1]["content"].split("=== FINDING TO CHECK ===\n")[1])


def ask(run, say, tmp_path, name="answers", reasoning=""):
    client = Client(say, reasoning)
    assert answer(run, B, client, tmp_path / name, problem=lambda r: bs.verdict_problem,
                  retry=bs.verdict_retry) == 0
    return client


def test_decisions_and_the_whole_chain(checker_runs, tmp_path):
    source = combine(checker_runs, tmp_path)
    run_postfilter(source=source, split_dir=SPLIT, filters=("F1", "F3a"), run_id="all-f",
                   runs_dir=tmp_path)
    run, _ = plan(tmp_path / "all-f", tmp_path)

    def say(messages):
        x = shown_finding(messages)
        if x["category"] == "infeasible":
            # An index in the path is accepted, as for the checkers.
            return verdict("keep", evidence=[{**ACCESS, "field": (
                "hosted_software[0].security_configuration.jtag_swd_debug_port_locked"),
                "quote": "false"}])
        if x["category"] == "unsupported":
            return verdict("drop", "unsupported", [])
        if x["location"]["object_id"] == "CSR-BRK-01.2":  # an invented quote
            return verdict("keep", "contradiction", [{**ACCESS, "quote": "no such text"}])
        return verdict("keep", "contradiction", [
            quote("AT-BRK-01-B3", "scoring_basis", "proficient personnel"),
            quote("AT-BRK-01-B3", "attack_potential.specialist_expertise.label", "Layman")])
    client = ask(run, say, tmp_path, reasoning="x" + MARK)
    assert len(client.calls) == 4
    s = bs.assemble_run(run_dir=run, answers=[tmp_path / "answers"])
    assert (s["source_findings"], s["findings"]) == (4, 2)
    assert {k: v for k, v in s["decisions"].items() if v} == {
        "keep": 2, "drop": 1, "drop_unverified": 1}
    assert s["requests"]["budget_stops"] == 4 and s["latency_s"] == 8.0
    x, = read(run / "cases/c-f5314d/findings.json")["findings"]
    assert x["evidence"][0]["field"] == \
        "hosted_software.security_configuration.jtag_swd_debug_port_locked"
    rules = tmp_path / "rules"
    assert rules_main(["--split", str(SPLIT), "--out", str(rules)]) == 0
    # The hybrid needs the same cases on both sides.
    config = read(rules / "config.json")
    (rules / "config.json").write_text(json.dumps({**config, "cases": CASES, "input_hashes": {
        k: v for k, v in config["input_hashes"].items() if k.split("/")[1] in CASES}}))
    h = hybrid.run_hybrid(rules_run=rules, llm_run=run, split_dir=SPLIT, run_id="h",
                          runs_dir=tmp_path)
    assert (h["llm_in"], h["llm_kept"]) == (2, 2)
    assert hybrid.llm_filters(read(run / "config.json")) == ["F1", "F3a"]


def test_a_recategorized_finding_merges_with_its_twin(checker_runs, tmp_path):
    run, _ = plan(combine(checker_runs, tmp_path), tmp_path)

    def say(messages):
        x = shown_finding(messages)
        if x["category"] == "contradiction":
            return verdict("drop", "contradiction", [])
        return verdict("keep" if x["category"] == "infeasible" else "recategorize")
    ask(run, say, tmp_path)
    s = bs.assemble_run(run_dir=run, answers=[tmp_path / "answers"])
    assert {k: v for k, v in s["decisions"].items() if v} == {"keep": 1, "drop": 2, "merged": 1}
    assert [x["category"] for x in read(run / "cases/c-f5314d/findings.json")["findings"]] == [
        "infeasible"]


def test_the_answers_for_both_serve_every_overlap_treatment(checker_runs, tmp_path):
    both, _ = plan(combine(checker_runs, tmp_path), tmp_path, "b-both")
    ask(both, lambda m: verdict("drop", shown_finding(m)["category"], []), tmp_path)
    for overlap in ("infeasible", "unsupported"):
        run, r = plan(combine(checker_runs, tmp_path, overlap), tmp_path, f"b-{overlap}")
        assert r["requests"]["distinct"] == 3
        s = bs.assemble_run(run_dir=run, answers=[tmp_path / "answers"])
        assert (s["source_findings"], s["findings"]) == (3, 0)


def test_an_invalid_verdict_is_retried_and_then_keeps_the_finding(checker_runs, tmp_path):
    run, _ = plan(combine(checker_runs, tmp_path), tmp_path)
    with pytest.raises(bs.VerifierError, match="4 of 4 requests have no answer"):
        bs.assemble_run(run_dir=run)
    client = ask(run, lambda m: "no json", tmp_path)
    assert len(client.calls) == 8
    assert '"analysis"' in client.calls[1][0][-1]["content"]
    s = bs.assemble_run(run_dir=run, answers=[tmp_path / "answers"])
    assert s["decisions"]["b_invalid"] == 4 and s["findings"] == 4
    assert (s["requests"]["invalid"], s["requests"]["retried"]) == (4, 4)


def test_command_line(checker_runs, tmp_path, capsys):
    source = combine(checker_runs, tmp_path)
    args = ["plan", "--source", str(source), "--split-dir", str(SPLIT), "--config", str(B),
            "--run-dir", str(tmp_path / "b")]
    assert bs.main(args) == 0 and bs.main(args) == 2
    assert bs.main(["assemble", "--run-dir", str(tmp_path / "b")]) == 2
    assert "have no answer" in capsys.readouterr().err
