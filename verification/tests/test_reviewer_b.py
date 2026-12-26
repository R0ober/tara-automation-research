import json
import re

import pytest

from review_fixtures import make_split, tara
from tara_verification.evaluation.metrics import load_run
from tara_verification.review.llm import reviewer_a as ra
from tara_verification.review.llm import reviewer_b as rb
from tara_verification.review.llm.__main__ import main as review_main
from tara_verification.review.llm.client import ClientError, FakeClient, ModelConfig

# Findings of the fake A run on c-aaaaaa, by index.
A_FINDINGS = [
    {"category": "contradiction",
     "location": {"scenario_id": "TS-1", "object_id": "AT-1-B1", "field": "target_component"},
     "claim": "First claim.",
     "evidence": [{"document": "tara", "object_id": "AT-1-B1", "field": "target_component",
                   "quote": "COMP-A", "relation": "quote"}]},
    {"category": "unsupported",
     "location": {"scenario_id": "TS-1", "object_id": "AT-1-B1", "field": "target_component"},
     "claim": "Second claim.",
     "evidence": [{"document": "tara", "object_id": "AT-1-B1", "field": "target_component",
                   "quote": "COMP-Z", "relation": "quote"}]},
    {"category": "contradiction",
     "location": {"scenario_id": "TS-1", "object_id": "TS-1",
                  "field": "risk_determination.inherent_risk_value"},
     "claim": "Third claim.",
     "evidence": [{"document": "tara", "object_id": "TS-1",
                   "field": "risk_determination.inherent_risk_value", "quote": "4",
                   "relation": "quote"}]},
]
TARA_COMP = {"document": "tara", "object_id": "AT-1-B1", "field": "target_component",
             "quote": "COMP-A", "relation": "quote"}
SPEC_OFF = {"document": "functional_specification", "object_id": None, "field": None,
            "quote": "It is disabled in production.", "relation": "quote"}
INVENTED = {"document": "functional_specification", "object_id": None, "field": None,
            "quote": "The debug header is fused off.", "relation": "quote"}
# The quote exists in the TARA, but not at the cited path (a path slip).
SLIP = {"document": "tara", "object_id": "AT-1-B1", "field": "attack_tree.children.0.title",
        "quote": "COMP-A", "relation": "quote"}


def verdict(decision, category="contradiction", evidence=(), reason="Because."):
    return {"decision": decision, "category": category, "evidence": list(evidence),
            "reason": reason}


def write_config(path, responses, **extra):
    (path.parent / f"{path.stem}.responses.json").write_text(json.dumps(responses), "utf-8")
    data = {"backend": "fake", "model": "fake", "context_tokens": 100_000,
            "responses_file": f"{path.stem}.responses.json", **extra}
    path.write_text(json.dumps(data), "utf-8")
    return path


@pytest.fixture
def split(tmp_path):
    return make_split(tmp_path / "ds", {"c-aaaaaa": tara(), "c-bbbbbb": tara("COMP-B")})


@pytest.fixture
def source(tmp_path, split):
    """A fake reviewer A run: three findings on c-aaaaaa, none on c-bbbbbb."""
    cfg = write_config(tmp_path / "a.json", {"c-aaaaaa": {"findings": A_FINDINGS}})
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--run-id", "a-run",
                        "--runs-dir", str(tmp_path / "runs")]) == 0
    return tmp_path / "runs" / "a-run"


def verdict2(decision, category="contradiction", evidence=(), analysis="Checked."):
    """An answer in the format of prompt v2."""
    return {"analysis": analysis, "category": category, "evidence": list(evidence),
            "decision": decision}


def run_b(tmp_path, split, source, responses, run_id="b-run", client=None, version="v1"):
    cfg = write_config(tmp_path / f"{run_id}.json", responses)
    config = ModelConfig(backend="fake", model="fake", context_tokens=100_000,
                         responses_file=str(tmp_path / f"{run_id}.responses.json"))
    summary = rb.run_verify(source=source, split_dir=split, config=config, config_raw={},
                            config_path=cfg, client=client or FakeClient(responses),
                            run_dir=tmp_path / "runs" / run_id, prompt_version=version)
    run = tmp_path / "runs" / run_id
    verdicts = json.loads((run / "cases/c-aaaaaa/verdicts.json").read_text())["verdicts"]
    return summary, run, verdicts


# ------------------------------------------------------------ decisions

def test_keep_drop_recategorize(tmp_path, split, source):
    summary, run, verdicts = run_b(tmp_path, split, source, {
        "c-aaaaaa#0": verdict("keep", evidence=[TARA_COMP]),
        "c-aaaaaa#1": verdict("drop", "unsupported"),
        "c-aaaaaa#2": verdict("recategorize", "infeasible", [TARA_COMP, SPEC_OFF]),
    })
    assert [v["effective"] for v in verdicts] == ["keep", "drop", "recategorize"]
    kept = json.loads((run / "cases/c-aaaaaa/findings.json").read_text())["findings"]
    assert [f["claim"] for f in kept] == ["First claim.", "Third claim."]
    # A's location and claim, B's category and evidence.
    assert kept[1]["category"] == "infeasible"
    assert kept[1]["location"] == A_FINDINGS[2]["location"]
    assert kept[1]["evidence"] == [TARA_COMP, SPEC_OFF]
    assert summary["decisions"]["keep"] == 1 and summary["decisions"]["drop"] == 1
    assert summary["source_findings"] == 3 and summary["findings"] == 2


def test_recategorize_to_the_same_category_is_keep(tmp_path, split, source):
    _, _, verdicts = run_b(tmp_path, split, source, {
        "c-aaaaaa#0": verdict("recategorize", "contradiction", [TARA_COMP, SPEC_OFF])})
    assert verdicts[0]["effective"] == "keep"


def test_invalid_output_keeps_a_finding_unchanged(tmp_path, split, source):
    summary, run, verdicts = run_b(tmp_path, split, source, {
        "c-aaaaaa#0": ["garbage", "still garbage"],
        "c-aaaaaa#1": ["garbage", verdict("drop", "unsupported")],
        "c-aaaaaa#2": verdict("keep", evidence=[])})  # keep without evidence is invalid
    assert [v["effective"] for v in verdicts] == ["b_invalid", "drop", "b_invalid"]
    assert verdicts[0]["retried"] and verdicts[0]["parse_error"]
    assert verdicts[1]["retried"] and verdicts[1]["verdict"]["decision"] == "drop"
    kept = json.loads((run / "cases/c-aaaaaa/findings.json").read_text())["findings"]
    assert kept == [A_FINDINGS[0], A_FINDINGS[2]]
    assert summary["decisions"]["b_invalid"] == 2


def test_unverified_evidence_drops_a_keep(tmp_path, split, source):
    _, _, verdicts = run_b(tmp_path, split, source, {
        "c-aaaaaa#0": verdict("keep", evidence=[INVENTED]),
        "c-aaaaaa#1": verdict("keep", "unsupported", [TARA_COMP, INVENTED]),
        "c-aaaaaa#2": verdict("keep", evidence=[SLIP, TARA_COMP]),
    })
    assert [v["effective"] for v in verdicts] == ["drop_unverified", "drop_unverified", "keep"]
    assert verdicts[0]["problems"] == ["B's evidence is not verified"]
    # A path slip counts as verified when another item resolves exactly.
    assert verdicts[2]["b_evidence"][0]["found_elsewhere"] is True


def test_a_path_slip_alone_is_not_verified(tmp_path, split, source):
    _, _, verdicts = run_b(tmp_path, split, source,
                           {"c-aaaaaa#0": verdict("keep", evidence=[SLIP])})
    assert verdicts[0]["effective"] == "drop_unverified"


@pytest.mark.parametrize("category, evidence, ok", [
    ("contradiction", [TARA_COMP], False),            # a single side
    ("contradiction", [TARA_COMP, SPEC_OFF], True),
    ("infeasible", [TARA_COMP], False),               # no excluding document text
    ("infeasible", [SPEC_OFF], True),
    ("unsupported", [SPEC_OFF, TARA_COMP], False),    # the TARA assertion is not first
    ("unsupported", [TARA_COMP], True),
])
def test_recategorize_needs_the_evidence_rules_of_the_new_category(
        tmp_path, split, source, category, evidence, ok):
    source_category = "unsupported" if category != "unsupported" else "contradiction"
    index = 1 if source_category == "unsupported" else 0
    _, _, verdicts = run_b(tmp_path, split, source,
                           {f"c-aaaaaa#{index}": verdict("recategorize", category, evidence)})
    assert verdicts[index]["effective"] == ("recategorize" if ok else "drop_unverified")


def test_client_error_keeps_the_finding_and_marks_the_case(tmp_path, split, source):
    class Broken:
        def complete(self, messages, **kw):
            raise ClientError("HTTP 500")

    summary, run, verdicts = run_b(tmp_path, split, source, {}, client=Broken())
    assert {v["effective"] for v in verdicts} == {"b_error"}
    status = json.loads((run / "cases/c-aaaaaa/status.json").read_text())
    assert status["status"] == "error" and "HTTP 500" in status["error"]
    assert summary["decisions"]["b_error"] == 3


# ------------------------------------------------------------ request content

def test_each_request_holds_one_finding_and_its_evidence_check(tmp_path, split, source):
    client = FakeClient({f"c-aaaaaa#{i}": verdict("drop") for i in range(3)})
    run_b(tmp_path, split, source, {}, client=client)
    users = [c["messages"][1]["content"] for c in client.calls]
    assert [c["case_id"] for c in client.calls] == ["c-aaaaaa#0", "c-aaaaaa#1", "c-aaaaaa#2"]
    for i, text in enumerate(users):
        claims = re.findall(r'"claim": "(\w+) claim\."', text)
        assert claims == [["First", "Second", "Third"][i]]
        assert text.index("=== TARA UNDER REVIEW") < text.index("=== FINDING TO CHECK ===")
    assert '"automatic_check": "found at the cited place"' in users[0]
    assert '"automatic_check": "not found at the cited place: ' in users[1]
    # All requests of a case share the documents as their prefix.
    prefix = users[0].split("=== FINDING TO CHECK ===")[0]
    assert all(u.startswith(prefix) for u in users)
    assert client.calls[0]["messages"][0]["content"] == rb.load_prompt()


def test_output_is_a_run_that_evaluation_reads(tmp_path, split, source):
    _, run, _ = run_b(tmp_path, split, source, {"c-aaaaaa#1": verdict("drop", "unsupported")})
    loaded = load_run(run)
    assert set(loaded["cases"]) == {"c-aaaaaa", "c-bbbbbb"}
    assert len(loaded["cases"]["c-aaaaaa"]["findings"]) == 2
    assert len(loaded["cases"]["c-aaaaaa"]["evidence"]) == 2
    config = loaded["config"]
    assert config["reviewer"] == "llm_b"
    assert config["source_run"]["run_id"] == "a-run"
    assert config["prompt"]["version"] == "v1"
    assert config["prompt"]["sha256"] == ra.sha256_text(rb.load_prompt())
    assert (run / config["prompt"]["path"]).read_text("utf-8") == rb.load_prompt()
    assert loaded["cases"]["c-bbbbbb"]["status"]["model_calls"] == 0


# ------------------------------------------------------------ input guards and resume

def test_refuses_labels_changed_inputs_and_existing_runs(tmp_path, split, source):
    run_b(tmp_path, split, source, {})
    with pytest.raises(rb.VerifierError, match="already exists"):
        run_b(tmp_path, split, source, {})
    labels = tmp_path / "ds" / "labels"
    labels.mkdir()
    with pytest.raises(rb.VerifierError, match="labels"):
        run_b(tmp_path, labels, source, {}, run_id="b2")
    (split / "cases" / "c-aaaaaa" / "tara.json").write_text("{}", "utf-8")
    with pytest.raises(rb.VerifierError, match="differs"):
        run_b(tmp_path, split, source, {}, run_id="b3")


def test_resume_skips_complete_cases(tmp_path, split, source):
    run_b(tmp_path, split, source, {})
    client = FakeClient({})
    cfg = tmp_path / "b-run.json"
    config = ModelConfig(backend="fake", model="fake", context_tokens=100_000,
                         responses_file=str(tmp_path / "b-run.responses.json"))
    rb.run_verify(source=source, split_dir=split, config=config, config_raw={},
                  config_path=cfg, client=client, run_dir=tmp_path / "runs" / "b-run",
                  resume=True)
    assert client.calls == []


def test_refuses_an_annotator_run(tmp_path, split, source):
    cfg = json.loads((source / "config.json").read_text())
    cfg["reviewer"] = "annotator"
    (source / "config.json").write_text(json.dumps(cfg))
    with pytest.raises(rb.VerifierError, match="annotator"):
        rb.load_source_run(source)


# ------------------------------------------------------------ prompt

def _section(text, heading):
    start = text.index(f"## {heading}\n")
    end = text.find("\n## ", start + 1)
    return text[start:end if end != -1 else len(text)]


@pytest.mark.parametrize("heading", ["Defect categories", "Methodology", "Not defects", "IDs"])
def test_b_prompt_reuses_the_v2_sections(heading):
    b, v2 = rb.load_prompt(), ra.load_prompt("v2")
    assert _section(b, heading) == _section(v2, heading)


def test_v1_prompt_is_unchanged():
    # The prompt of runs a2b1-r1 and t2b1-r1.
    assert ra.sha256_text(rb.load_prompt("v1")) == \
        "0359e045c7bdcee24e9abf70541bfc7013f6689ac6c640d36e2e820a6b0376bb"


def test_v2_prompt_keeps_methodology_and_ids_and_drops_the_explicit_wording():
    v1, v2 = rb.load_prompt("v1"), rb.load_prompt("v2")
    for heading in ("Methodology", "IDs"):
        assert _section(v2, heading) == _section(v1, heading)
    assert "explicit" not in v2.lower()
    decision = _section(v2, "Decision")
    assert "must agree with the analysis" in decision and "equally serious" in decision
    for tilt in ("insufficient", "in doubt", "not sure", "unsure", "sounds plausible"):
        assert tilt not in decision.lower()


def test_v2_prompt_is_unchanged_and_names_values_without_a_basis():
    # The prompt of runs t2b2-r1 and rulesb2-r1.
    text = rb.load_prompt("v2")
    assert ra.sha256_text(text) == \
        "6e658ece9ae6b57f2a614d036206394fc9e3cc875d4b71500054bd288791dea4"
    categories = _section(text, "Defect categories")
    assert "gives no rationale" in categories
    assert "no security measure has been verified" in categories


def test_v2_asks_for_the_analysis_first_and_the_decision_last():
    schema = rb.verdict_schema("v2")
    assert list(schema["properties"]) == schema["required"] == \
        ["analysis", "category", "evidence", "decision"]
    output = _section(rb.load_prompt("v2"), "Output")
    keys = ['{"analysis"', '"category":', '"evidence":', '"decision":']
    assert [output.index(k) for k in keys] == sorted(output.index(k) for k in keys)
    assert list(rb.verdict_schema()["properties"]) == \
        ["decision", "category", "evidence", "reason"]


def test_v2_run_records_the_version_and_the_analysis(tmp_path, split, source):
    client = FakeClient({"c-aaaaaa#0": verdict2("keep", evidence=[TARA_COMP, SPEC_OFF]),
                         "c-aaaaaa#1": verdict2("drop", "unsupported"),
                         # The v1 format is invalid under v2, twice: b_invalid.
                         "c-aaaaaa#2": [verdict("drop"), verdict("drop")]})
    _, run, verdicts = run_b(tmp_path, split, source, {}, client=client, version="v2")
    assert [v["effective"] for v in verdicts] == ["keep", "drop", "b_invalid"]
    assert verdicts[0]["verdict"]["analysis"] == "Checked."
    config = json.loads((run / "config.json").read_text())
    assert config["prompt"]["version"] == "v2"
    assert config["prompt"]["path"] == "prompt/reviewer_b.v2.system.txt"
    assert config["prompt"]["sha256"] == ra.sha256_text(rb.load_prompt("v2"))
    assert (run / config["prompt"]["path"]).read_text("utf-8") == rb.load_prompt("v2")
    assert client.calls[0]["messages"][0]["content"] == rb.load_prompt("v2")
    retry = client.calls[-1]["messages"][-1]["content"]
    assert retry.index('"analysis"') < retry.index('"decision"') and '"reason"' not in retry


def test_unknown_prompt_version_is_refused(tmp_path, split, source):
    with pytest.raises(rb.VerifierError, match="unknown reviewer B prompt version"):
        run_b(tmp_path, split, source, {}, version="v9")


def test_b_checks_a_rule_reviewer_run(tmp_path, split):
    from tara_verification.review.rules.__main__ import main as rules_main
    assert rules_main(["--split", str(split), "--out", str(tmp_path / "runs" / "rules-run")]) == 0
    rules = rb.load_source_run(tmp_path / "runs" / "rules-run")
    n = sum(len(c["findings"]) for c in rules["cases"].values())
    assert n > 0
    client = FakeClient({f"{cid}#{i}": verdict2("drop", f["category"])
                         for cid, c in rules["cases"].items()
                         for i, f in enumerate(c["findings"])})
    summary, run, _ = run_b(tmp_path, split, tmp_path / "runs" / "rules-run", {},
                            client=client, version="v2")
    assert summary["source_findings"] == summary["decisions"]["drop"] == n
    assert json.loads((run / "config.json").read_text())["source_run"]["reviewer"] == "rules"


def test_b_prompt_states_keep_and_drop_conditions():
    text = rb.load_prompt()
    decision = _section(text, "Decision")
    for word in ('"keep"', '"drop"', '"recategorize"', "Not defects", "evidence rules"):
        assert word in decision


# ------------------------------------------------------------ command line

def test_cli(tmp_path, split, source, capsys):
    from tara_verification.review.llm.verify import main
    cfg = write_config(tmp_path / "b.json", {"c-aaaaaa#0": verdict("drop")})
    args = ["--source-run", str(source), "--split-dir", str(split), "--config", str(cfg),
            "--run-id", "b-cli", "--runs-dir", str(tmp_path / "runs")]
    assert main(args) == 0
    err = capsys.readouterr().err
    assert "3 findings checked, 2 kept" in err and "b_invalid 2" in err
    assert main(args) == 2  # the run exists
    assert main(args + ["--resume"]) == 0
    labels = tmp_path / "ds" / "labels"
    labels.mkdir()
    assert main(["--source-run", str(source), "--split-dir", str(labels), "--config",
                 str(cfg), "--run-id", "b-cli2", "--runs-dir", str(tmp_path / "runs")]) == 2
