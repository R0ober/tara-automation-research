"""Reviewer D: units, context, answer store, shards, guards and the run record.
No network: answers come from a fake client."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from tara_verification.evaluation.metrics import evaluate
from tara_verification.evaluation.issues import default_table_path, load_table
from tara_verification.review import hybrid
from tara_verification.review.llm import reviewer_d as rd
from tara_verification.review.llm.answers import (AnswerStore, MissingAnswer, request_key,
                                                  shard_of)
from tara_verification.review.llm.client import ClientError, Completion
from tara_verification.review.llm.postfilter import run_postfilter
from tara_verification.review.llm.units import (FACTORS, claim_units, control_units,
                                                feasibility_units, rationale_units)
from tara_verification.review.rules.__main__ import main as rules_main

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs" / "minerva-qwen3.6-35b-a3b-d.json"
CONFIG_SHA = hashlib.sha256(CONFIG.read_bytes()).hexdigest()
V1, TUNE = ROOT / "datasets/v1", ROOT / "datasets/dev-ext/tune"
MARK = json.loads(CONFIG.read_text())["request_extra"]["reasoning_budget_message"]

EMPTY = json.dumps({"analysis": "The step agrees with the documents.", "findings": []})
F5314D = json.dumps({"analysis": "The step does not use the stated access.", "findings": [{
    "field": "technical_detail", "claim": "The header needs access to the board.",
    "evidence": [
        {"document": "tara", "object_id": "AT-BRK-01-B4", "field": "technical_detail",
         "quote": "plugs a bespoke adapter into the OBD-II diagnostic connector",
         "relation": "quote"},
        {"document": "item_definition", "object_id": "COMP-BPSU",
         "field": "hosted_software[0].security_configuration.jtag_swd_debug_port_locked",
         "quote": "false", "relation": "quote"}]}]})


class Client:
    """Answers by a function of the user message."""

    def __init__(self, answer=lambda text: EMPTY, reasoning=""):
        self.answer, self.reasoning, self.calls = answer, reasoning, []

    def complete(self, messages, *, case_id=None, **params):
        self.calls.append((messages, params))
        content = self.answer(messages[-1]["content"])
        if isinstance(content, Exception):
            raise content
        raw = {"choices": [{"message": {"content": content,
                                        "reasoning_content": self.reasoning},
                            "finish_reason": "stop"}]}
        tokens = sum(len(m["content"]) for m in messages) // 3
        return Completion(content=content, raw=raw, latency_s=2.0,
                          usage={"prompt_tokens": tokens, "completion_tokens": 50})


def plan(tmp_path, run_id="d1", split=V1 / "dev", cases=None, **kw):
    kw.setdefault("ledger", tmp_path / "ledger.json")
    return rd.plan_run(split_dir=split, config_path=CONFIG, run_dir=tmp_path / run_id,
                       checkers=kw.pop("checkers", {"feasibility": "v1"}), case_ids=cases, **kw)


def answer(tmp_path, client, run_id="d1", out="answers-out", shard="1/1"):
    return rd.answer_requests(requests_file=tmp_path / run_id / "requests.json",
                              config_sha256=CONFIG_SHA, answers=tmp_path / out,
                              client=client, shard=shard)


def read(path):
    return json.loads(Path(path).read_text("utf-8"))


def case_units(cid, dataset=V1, units=feasibility_units):
    d = dataset / "dev/cases" / cid
    return {u.object_id: u for u in units(
        read(d / "tara.json"), read(d / "item-definition.json"),
        (d / "functional-specification.txt").read_text("utf-8"))}


# ---------------------------------------------------------------- units and context

def test_units_are_the_steps_and_hold_no_scores():
    units = case_units("c-f5314d")
    assert {"AT-BRK-01-B3", "AT-BRK-01-B4", "AT-BRK-04-B1"} <= set(units)
    assert not any(o.endswith("ROOT") for o in units)
    for u in units.values():
        text = "\n".join(t for _, t in u.parts)
        assert "attack_potential" not in text and "risk_determination" not in text
        assert [h for h, _ in u.parts] == [
            "OBJECT TO CHECK", "TARA CONTEXT", "ITEM DEFINITION (excerpt)",
            "FUNCTIONAL SPECIFICATION (excerpt)"]


def test_a_null_field_is_neither_shown_nor_offered():
    unit = case_units("c-22c335")["AT-BRK-04-B1"]
    assert "scoring_basis" not in unit.fields and "scoring_basis" not in unit.parts[0][1]
    assert "technical_detail" in unit.fields


def test_components_named_in_the_text_are_in_the_context():
    # AT-OTA-02-B1 targets COMP-EBCM and names COMP-ADAS and COMP-CGW.
    item = json.loads(case_units("c-de5c78")["AT-OTA-02-B1"].parts[2][1])
    assert {c["component_id"] for c in item["components"]} == {"COMP-EBCM", "COMP-ADAS",
                                                               "COMP-CGW"}
    assert {"CONN-04", "CONN-05"} <= {c["connection_id"] for c in item["connections"]}


@pytest.mark.parametrize("dataset, checker, operators, defects", [
    (V1, "feasibility", "I2 I3 I4", 5), (TUNE, "feasibility", "I2 I3 I4", 7),
    (V1, "claim", "U2 U3 U5", 1), (TUNE, "claim", "U2 U3 U5", 12),
    (V1, "rationale", "C7", 1), (TUNE, "rationale", "C7", 5),
    (V1, "control", "C8", 2), (TUNE, "control", "C8", 6)])
def test_context_holds_the_label_evidence_of_every_defect(dataset, checker, operators, defects):
    found, units = 0, rd.CHECKERS[checker].units
    for case in sorted((dataset / "dev/cases").iterdir()):
        label = read(dataset / "labels" / f"{case.name}.json")
        for d in label["defects"]:
            if d["operator"] not in operators.split():
                continue
            assert (d["tier"], d["category"]) == ("L", rd.CHECKERS[checker].category)
            unit = case_units(case.name, dataset, units)[d["location"]["object_id"]]
            path = rd.CHECKERS[checker].field_path
            assert d["location"]["field"] in [path.format(f) for f in unit.fields]
            text = " ".join("\n".join(t for _, t in unit.parts).split())
            for e in d["evidence"]:
                if e["quote"] and e["relation"] == "quote":
                    assert " ".join(e["quote"].split()) in text, (case.name, e)
            found += 1
    assert found == defects


def test_claim_units_are_the_steps_with_the_whole_documents():
    steps, claims = case_units("c-de5c78"), case_units("c-de5c78", units=claim_units)
    case = V1 / "dev/cases/c-de5c78"
    assert list(claims) == list(steps)
    for oid, u in claims.items():
        assert (u.fields, u.parts[:2]) == (steps[oid].fields, steps[oid].parts[:2])
        assert json.loads(u.parts[2][1]) == read(case / "item-definition.json")
        assert u.parts[3][1] == (case / "functional-specification.txt").read_text().rstrip()


def rated_node(**changes):
    factors = {f: {"label": "L", "score": 7} for f in FACTORS}
    return {"node_id": "N1", "scoring_basis": "Text.",
            "attack_potential": {**factors, "total_score": 35, **changes}}


def rationale_of(node):
    return rationale_units({"tara_metadata": {"methodology": {
        "attack_potential_parameters": {"equipment": {"L": 7}}}},
        "threat_scenarios_and_attack_trees": [
            {"threat_scenario_id": "S", "attack_tree": {"node_id": "R", "children": [node]}}]},
        {}, "")


def test_rationale_units_show_ratings_text_and_tables_only():
    unit, = rationale_of(rated_node())
    assert unit.object_id == "N1" and unit.fields == FACTORS
    assert [h for h, _ in unit.parts] == ["OBJECT TO CHECK", "TARA CONTEXT (factor tables)"]
    shown = json.loads(unit.parts[0][1])
    assert shown == {"node_id": "N1", "scoring_basis": "Text.",
                     "attack_potential": {f: {"label": "L"} for f in FACTORS}}
    assert json.loads(unit.parts[1][1]) == {
        "attack_potential_parameters": {"equipment": {"L": 7}}}


def test_rationale_offers_only_rated_factors_and_skips_nodes_without_them():
    unit, = rationale_of(rated_node(equipment={"label": None}, elapsed_time=None))
    assert unit.fields == ("specialist_expertise", "knowledge_of_item", "window_of_opportunity")
    assert rationale_of({**rated_node(), "scoring_basis": None}) == []
    assert rationale_of({**rated_node(), "attack_potential": None}) == []


def test_control_units_are_the_requirements_with_goals_and_steps():
    units = case_units("c-de5c78", units=control_units)
    tara = read(V1 / "dev/cases/c-de5c78/tara.json")
    assert set(units) == {
        r["requirement_id"] for s in tara["threat_scenarios_and_attack_trees"]
        for r in s["proposed_risk_treatment"]["cybersecurity_requirements"]}
    unit = units["CSR-OTA-02.1"]
    assert unit.fields == ("description",)
    context = json.loads(unit.parts[1][1])
    assert [g["goal_id"] for g in context["cybersecurity_goals"]] == ["CG-OTA-02"]
    assert {s["node_id"] for s in context["attack_steps"]} == {"AT-OTA-02-B1", "AT-OTA-02-B2"}
    assert context["damage_scenario"]
    for u in units.values():
        assert "attack_potential" not in u.parts[1][1] and "scoring_basis" not in u.parts[1][1]


def test_control_shows_the_components_and_interfaces_of_the_steps():
    # c-8abcc3: the requirement is about another component than the attack step.
    unit = case_units("c-8abcc3", units=control_units)["CSR-BRK-04.2"]
    item = json.loads(unit.parts[2][1])
    steps = json.loads(unit.parts[1][1])["attack_steps"]
    assert {s["target_component"] for s in steps} <= {c["component_id"]
                                                       for c in item["components"]}
    assert {s["target_interface"] for s in steps} <= {i["interface_id"]
                                                       for i in item["interfaces"]}


# ---------------------------------------------------------------- plan

@pytest.mark.parametrize("checker, version, dataset, units, distinct", [
    ("feasibility", "v3", V1, 220, 36), ("feasibility", "v3", TUNE, 218, 39),
    ("claim", "v1", V1, 220, 36), ("claim", "v1", TUNE, 218, 39),
    ("rationale", "v1", V1, 143, 10), ("rationale", "v1", TUNE, 131, 16),
    ("control", "v1", V1, 258, 39), ("control", "v1", TUNE, 246, 51)])
def test_plan_sizes_are_those_of_the_design(tmp_path, dataset, units, distinct, checker,
                                            version):
    r = plan(tmp_path, split=dataset / "dev", checkers={checker: version})
    assert r["requests"] == {"units": units, "distinct": distinct,
                             "cache_hits": units - distinct}
    doc = read(tmp_path / "d1" / "requests.json")
    keys = [x["key"] for x in doc["requests"]]
    assert keys == sorted(set(keys)) and len(keys) == distinct
    planned = {u["key"] for us in read(tmp_path / "d1/plan.json").values() for u in us}
    assert planned == set(keys)


def test_requests_name_no_case_and_no_label_word(tmp_path):
    plan(tmp_path)
    doc = read(tmp_path / "d1" / "requests.json")
    assert all(set(r) == {"key", "checker", "fields", "messages", "params"}
               for r in doc["requests"])
    text = json.dumps(doc)
    for cid in read(tmp_path / "d1/config.json")["cases"]:
        assert cid not in text
    for word in ("defect_id", "accepted_locations", "case_type"):
        assert word not in text


def test_request_parameters(tmp_path):
    plan(tmp_path, cases=["c-22c335"])
    r = read(tmp_path / "d1/requests.json")["requests"][0]
    assert r["params"]["temperature"] == 0 and r["params"]["max_tokens"] == 6144
    assert r["params"]["reasoning_budget_tokens"] == 4096
    schema = r["params"]["response_format"]["json_schema"]["schema"]
    findings = schema["properties"]["findings"]
    assert findings["maxItems"] == 1
    assert findings["items"]["properties"]["field"]["enum"] == r["fields"]
    assert "category" not in findings["items"]["properties"]


def test_the_key_depends_on_the_whole_request_and_the_config():
    m, p = [{"role": "user", "content": "x"}], {"seed": 1, "temperature": 0}
    key = request_key("sha", m, p)
    assert key == request_key("sha", m, {"temperature": 0, "seed": 1})
    assert len({key, request_key("other", m, p), request_key("sha", m, {**p, "seed": 2}),
                request_key("sha", [{"role": "user", "content": "y"}], p)}) == 4


def test_a_plan_is_never_overwritten(tmp_path):
    plan(tmp_path, cases=["c-22c335"])
    with pytest.raises(rd.DecomposedError, match="exists"):
        plan(tmp_path, cases=["c-22c335"])


@pytest.mark.parametrize("text", ["nothing=v1", "feasibility=v9"])
def test_unknown_checkers_and_versions_are_refused(text):
    with pytest.raises(rd.DecomposedError):
        rd.parse_checkers(text)


# ---------------------------------------------------------------- guards

@pytest.mark.parametrize("split", ["v1/test", "v1/dev/../test", "x/TEST/dev"])
def test_a_test_split_is_refused_before_it_is_read(tmp_path, split):
    with pytest.raises(rd.DecomposedError, match="test split"):
        plan(tmp_path, split=tmp_path / split)
    assert not (tmp_path / "d1").exists()


def test_labels_and_dataset_roots_are_refused(tmp_path):
    for split in (V1 / "labels", V1):
        with pytest.raises(rd.ReviewerError):
            plan(tmp_path, split=split)
    assert not (tmp_path / "d1").exists()


def fake_holdout(tmp_path):
    """A copy of one v1 dev case under a holdout path; no real holdout data."""
    split = tmp_path / "ds/holdout/dev"
    shutil.copytree(V1 / "dev/cases/c-22c335", split / "cases/c-22c335")
    return split


def test_holdout_needs_an_unused_look(tmp_path):
    split, ledger = fake_holdout(tmp_path), tmp_path / "ledger.json"
    for look in (None, 0, 4):
        with pytest.raises(rd.DecomposedError):
            plan(tmp_path, split=split, holdout_look=look)
    assert not ledger.exists()
    assert plan(tmp_path, split=split, holdout_look=1)["holdout_look"] == 1
    assert [(e["look"], e["run_id"]) for e in read(ledger)] == [(1, "d1")]
    with pytest.raises(rd.DecomposedError, match="used up"):
        plan(tmp_path, "d2", split=split, holdout_look=1)
    plan(tmp_path, "d3", split=split, holdout_look=2)
    with pytest.raises(rd.DecomposedError, match="not a holdout"):
        plan(tmp_path, "d4", holdout_look=3)


def test_the_real_ledger_is_untouched():
    assert not rd.DEFAULT_LEDGER.exists() or len(read(rd.DEFAULT_LEDGER)) <= rd.MAX_LOOKS


# ---------------------------------------------------------------- answers

def test_equal_requests_are_sent_once_and_a_second_pass_sends_nothing(tmp_path):
    plan(tmp_path)
    client = Client()
    assert answer(tmp_path, client) == 0 and len(client.calls) == 36
    assert answer(tmp_path, client) == 0 and len(client.calls) == 36


def test_shards_cover_every_request_once(tmp_path):
    plan(tmp_path)
    clients = [Client() for _ in range(3)]
    for i, c in enumerate(clients, 1):
        assert answer(tmp_path, c, out=f"s{i}", shard=f"{i}/3") == 0
    assert [len(c.calls) for c in clients] == [12, 12, 12]
    dirs = [tmp_path / f"s{i}" for i in (1, 2, 3)]
    with pytest.raises(rd.DecomposedError, match="12 of 36 requests have no answer"):
        rd.assemble_run(run_dir=tmp_path / "d1", answers=dirs[:2])
    s = rd.assemble_run(run_dir=tmp_path / "d1", answers=dirs)
    assert s["cases"] == 43 and s["status_counts"]["ok"] == 43


@pytest.mark.parametrize("shard", ["0/2", "3/2", "x", "1", "1/0"])
def test_bad_shards(shard):
    with pytest.raises(ValueError):
        shard_of([1, 2], shard)


def test_a_failed_request_is_not_stored_and_is_asked_again(tmp_path):
    plan(tmp_path, cases=["c-22c335"])
    n = len(read(tmp_path / "d1/requests.json")["requests"])
    assert answer(tmp_path, Client(lambda _: ClientError("down"))) == n
    assert not list((tmp_path / "answers-out").glob("*.json"))
    client = Client()
    assert answer(tmp_path, client) == 0 and len(client.calls) == n


def test_another_config_or_a_changed_request_is_refused(tmp_path):
    plan(tmp_path, cases=["c-22c335"])
    f = tmp_path / "d1/requests.json"
    with pytest.raises(rd.DecomposedError, match="another model config"):
        rd.answer_requests(requests_file=f, config_sha256="0", answers=tmp_path / "a",
                           client=Client())
    doc = read(f)
    doc["requests"][0]["messages"][1]["content"] += " "
    f.write_text(json.dumps(doc), "utf-8")
    with pytest.raises(rd.DecomposedError, match="does not match its key"):
        answer(tmp_path, Client())


def test_a_truncated_answer_file_counts_as_missing(tmp_path):
    store = AnswerStore(tmp_path)
    (tmp_path / "abc.json").write_text('{"key": "ab', "utf-8")
    with pytest.raises(MissingAnswer):
        store.get("abc")


def test_merge_refuses_two_different_answers(tmp_path):
    a, b = AnswerStore(tmp_path / "a"), AnswerStore(tmp_path / "b")
    a.put("k", Completion(content="x", raw={"x": 1}))
    b.put("k", Completion(content="x", raw={"x": 1}, latency_s=9.0))
    assert a.merge(b.root) == 0
    b.put("k", Completion(content="y", raw={"x": 2}))
    with pytest.raises(ValueError, match="two different answers"):
        a.merge(b.root)


@pytest.mark.parametrize("change, error", [
    (lambda f: f.update(field="node_id"), "field must be one of"),
    (lambda f: f.update(claim=" "), "claim"),
    (lambda f: f.update(evidence=[]), "evidence"),
    (lambda f: f.update(category="infeasible"), "exactly the keys"),
    (lambda f: f["evidence"][0].update(relation="absent"), "must quote"),
    (lambda f: f["evidence"][0].update(quote=None), "must quote"),
    (lambda f: f["evidence"][0].update(document="labels"), ""),
])
def test_invalid_findings(change, error):
    data = json.loads(F5314D)
    fields = ["technical_detail"]
    assert rd.parse_answer(json.dumps(data), fields)[1] is None
    change(data["findings"][0])
    answer_, problem = rd.parse_answer(json.dumps(data), fields)
    assert answer_ is None and problem and error in problem


@pytest.mark.parametrize("text", [None, "", "no json", "[]", '{"findings": []}',
                                  '{"analysis": 1, "findings": []}'])
def test_invalid_answers(text):
    assert rd.parse_answer(text, ["title"])[0] is None


# ---------------------------------------------------------------- assemble

def is_f5314d(text):
    return "bespoke adapter into the OBD-II" in text.split("=== TARA CONTEXT")[0]


def test_run_through_postfilter_hybrid_and_evaluation(tmp_path):
    plan(tmp_path, dataset_manifest_sha256="abc")
    client = Client(lambda t: F5314D if is_f5314d(t) else EMPTY, reasoning="x" + MARK)
    assert answer(tmp_path, client) == 0
    run = tmp_path / "d1"
    s = rd.assemble_run(run_dir=run, answers=[tmp_path / "answers-out"])
    assert s["findings"] == s["distinct_requests_with_finding"] == 1
    assert s["requests"]["budget_stops"] == 36 and s["requests"]["cache_hits"] == 184
    # Calls and time count once per distinct request.
    assert s["model_calls"] == 36 and s["latency_s"] == 72.0

    config = read(run / "config.json")
    assert config["reviewer"] == "llm_d" and config["dataset"]["manifest_sha256"] == "abc"
    case = run / "cases/c-f5314d"
    f, = read(case / "findings.json")["findings"]
    assert f["category"] == "infeasible"
    assert f["location"] == {"scenario_id": "TS-BRK-01", "object_id": "AT-BRK-01-B4",
                             "field": "technical_detail"}
    # The list index is removed, so the old lookup resolves the path.
    assert f["evidence"][1]["field"] == \
        "hosted_software.security_configuration.jtag_swd_debug_port_locked"
    assert read(case / "evidence.json")["findings"][0]["all_resolved"]
    assert "[0]" in read(case / "evidence_v2.json")["findings"][0][1]["field"]
    raw = {u["object_id"]: u for u in read(case / "raw.json")["units"]}
    assert raw["AT-BRK-01-B4"]["finding_index"] == 0
    assert raw["AT-BRK-01-B3"]["finding_index"] is None

    split = V1 / "dev"
    r = run_postfilter(source=run, split_dir=split, filters=("F1", "F3a"), run_id="d1-f",
                       runs_dir=tmp_path)
    assert (r.findings_in, r.findings_out) == (1, 1)
    rules = tmp_path / "rules"
    assert rules_main(["--split", str(split), "--out", str(rules)]) == 0
    h = hybrid.run_hybrid(rules_run=rules, llm_run=r.run_dir, split_dir=split, run_id="h",
                          runs_dir=tmp_path)
    assert (h["rules"], h["llm_kept"], h["llm_f2"]) == (39, 1, 0)
    table = load_table(default_table_path())
    for path, tp in ((run, 1), (tmp_path / "h", 40)):
        t = evaluate(V1 / "labels", path, None, table)["totals"]
        assert (t["tp"], t["fp"]) == (tp, 0)


def test_a_claim_finding_is_unsupported_and_the_checkers_run_together(tmp_path):
    case = "c-f5314d"
    r = plan(tmp_path, cases=[case], checkers={"feasibility": "v3", "claim": "v1"})
    n = r["requests"]["units"]
    assert r["requests"]["distinct"] == n and set(r["prompts"]) == {"feasibility", "claim"}
    assert answer(tmp_path, Client(lambda t: F5314D if is_f5314d(t) else EMPTY)) == 0
    rd.assemble_run(run_dir=tmp_path / "d1", answers=[tmp_path / "answers-out"])
    found = read(tmp_path / "d1/cases" / case / "findings.json")["findings"]
    assert [f["category"] for f in found] == ["infeasible", "unsupported"]
    assert len({f["location"]["object_id"] for f in found}) == 1


def rationale_answer(field):
    return json.dumps({"analysis": "The text says proficient.", "findings": [{
        "field": field, "claim": "The text describes proficient personnel.",
        "evidence": [
            {"document": "tara", "object_id": "AT-BRK-01-B3", "field": "scoring_basis",
             "quote": "proficient personnel", "relation": "quote"},
            {"document": "tara", "object_id": "AT-BRK-01-B3",
             "field": "attack_potential.specialist_expertise.label",
             "quote": "Layman", "relation": "quote"}]}]})


def run_rationale(tmp_path, reply):
    """c-066e6a: the text says "proficient personnel", the rating is Layman."""
    plan(tmp_path, cases=["c-066e6a"], checkers={"rationale": "v1"})
    client = Client(lambda t: reply(t) if "Layman\"\n" in t or t.startswith("Your previous")
                    else EMPTY)
    assert answer(tmp_path, client) == 0
    s = rd.assemble_run(run_dir=tmp_path / "d1", answers=[tmp_path / "answers-out"])
    case = tmp_path / "d1/cases/c-066e6a"
    return client, s, case, read(case / "findings.json")["findings"]


def test_a_rationale_finding_gets_the_path_of_the_rating(tmp_path):
    client, s, case, (f,) = run_rationale(
        tmp_path, lambda t: rationale_answer("specialist_expertise"))
    assert f["category"] == "contradiction"
    assert f["location"] == {"scenario_id": "TS-BRK-01", "object_id": "AT-BRK-01-B3",
                             "field": "attack_potential.specialist_expertise.label"}
    assert read(case / "evidence.json")["findings"][0]["all_resolved"]
    # The model's own word stays on record.
    raw = {u["object_id"]: u for u in read(case / "raw.json")["units"]}
    assert raw["AT-BRK-01-B3"]["answer"]["findings"][0]["field"] == "specialist_expertise"
    t = run_postfilter(source=tmp_path / "d1", split_dir=V1 / "dev", filters=("F1", "F3a"),
                       run_id="d1-f", runs_dir=tmp_path)
    assert (t.findings_in, t.findings_out) == (1, 1)
    totals = evaluate(V1 / "labels", tmp_path / "d1", None, load_table(default_table_path()))
    assert (totals["totals"]["tp"], totals["totals"]["fp"]) == (1, 0)


NOT_FACTORS = ["expertise", "attack_potential.specialist_expertise.label", "scoring_basis",
               "total_score", "Specialist_Expertise", ""]


@pytest.mark.parametrize("field", NOT_FACTORS)
def test_a_name_that_is_no_factor_is_retried_and_then_counts_as_invalid(tmp_path, field):
    client, s, case, found = run_rationale(tmp_path, lambda t: rationale_answer(field))
    retry = [m for m, _ in client.calls if len(m) == 4]
    assert len(retry) == 1 and "field must be one of" in retry[0][-1]["content"]
    assert "specialist_expertise" in retry[0][-1]["content"]
    assert (s["requests"]["retried"], s["requests"]["invalid"]) == (1, 1)
    assert found == [] and s["status_counts"]["invalid_output"] == 1
    assert "field must be one of" in read(case / "status.json")["error"]


def test_a_factor_named_on_the_retry_is_used(tmp_path):
    client, s, case, found = run_rationale(tmp_path, lambda t: rationale_answer(
        "specialist_expertise" if t.startswith("Your previous") else "expertise"))
    assert (s["requests"]["retried"], s["requests"]["invalid"]) == (1, 0)
    assert [f["location"]["field"] for f in found] == [
        "attack_potential.specialist_expertise.label"]


def test_a_factor_that_the_node_does_not_rate_is_invalid():
    unit, = rationale_of(rated_node(equipment={"label": None}))
    assert rd.parse_answer(rationale_answer("specialist_expertise"), unit.fields)[1] is None
    assert "field must be one of" in rd.parse_answer(rationale_answer("equipment"),
                                                     unit.fields)[1]


def test_a_control_finding_is_a_contradiction_on_the_description(tmp_path):
    plan(tmp_path, cases=["c-57baa8"], checkers={"control": "v1"})
    found = json.dumps({"analysis": "It protects a message, not the calibration.", "findings": [{
        "field": "description", "claim": "The control does not protect the calibration.",
        "evidence": [{"document": "tara", "object_id": "CG-BRK-01", "field": "description",
                      "quote": "Protect pedal zero-point calibration", "relation": "quote"}]}]})
    client = Client(lambda t: found if "freshness counter to the pedal" in t else EMPTY)
    assert answer(tmp_path, client) == 0
    s = rd.assemble_run(run_dir=tmp_path / "d1", answers=[tmp_path / "answers-out"])
    assert s["findings"] == 1
    f, = read(tmp_path / "d1/cases/c-57baa8/findings.json")["findings"]
    assert f["category"] == "contradiction"
    assert f["location"] == {"scenario_id": "TS-BRK-01", "object_id": "CSR-BRK-01.2",
                             "field": "description"}
    split = V1 / "dev"
    t = run_postfilter(source=tmp_path / "d1", split_dir=split, filters=("F1", "F3a"),
                       run_id="d1-f", runs_dir=tmp_path)
    assert (t.findings_in, t.findings_out) == (1, 1)


def test_an_invalid_answer_is_retried_once_and_replayed(tmp_path):
    plan(tmp_path, cases=["c-f5314d"])
    client = Client(lambda t: EMPTY if t.startswith("Your previous") else "no json")
    n = len(read(tmp_path / "d1/requests.json")["requests"])
    assert answer(tmp_path, client) == 0 and len(client.calls) == 2 * n
    s = rd.assemble_run(run_dir=tmp_path / "d1", answers=[tmp_path / "answers-out"])
    assert s["requests"]["retried"] == n and s["requests"]["invalid"] == 0
    assert s["model_calls"] == 2 * n


def test_an_answer_that_stays_invalid_marks_the_case_and_keeps_other_findings(tmp_path):
    plan(tmp_path, cases=["c-f5314d"])

    def reply(text):
        return F5314D if is_f5314d(text) else "no json"
    assert answer(tmp_path, Client(reply)) == 0
    s = rd.assemble_run(run_dir=tmp_path / "d1", answers=[tmp_path / "answers-out"])
    assert s["status_counts"]["invalid_output"] == 1 and s["findings"] == 1
    assert "not valid JSON" in read(tmp_path / "d1/cases/c-f5314d/status.json")["error"]


def test_jobs_with_different_weights_are_refused(tmp_path):
    plan(tmp_path, cases=["c-22c335"])
    answer(tmp_path, Client())
    runtimes = [{"model": {"sha256": s}, "llama_image": {"sha256": "i"}} for s in ("a", "b")]
    with pytest.raises(rd.DecomposedError, match="different model files"):
        rd.assemble_run(run_dir=tmp_path / "d1", answers=[tmp_path / "answers-out"],
                        runtimes=runtimes)
    rd.assemble_run(run_dir=tmp_path / "d1", answers=[tmp_path / "answers-out"],
                    runtimes=runtimes[:1])
    assert read(tmp_path / "d1/config.json")["runtime"] == runtimes[0]


def test_command_line(tmp_path, capsys):
    args = ["plan", "--split-dir", str(V1 / "dev"), "--config", str(CONFIG),
            "--run-dir", str(tmp_path / "d1"), "--cases", "c-22c335"]
    assert rd.main(args) == 0
    assert rd.main(args) == 2 and "exists" in capsys.readouterr().err
    assert rd.main(["assemble", "--run-dir", str(tmp_path / "d1")]) == 2
    assert "have no answer" in capsys.readouterr().err
