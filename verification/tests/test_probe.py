"""The focused probe (experiments/probe): context, bundle, runner and scoring.
No network: answers come from a fake client."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tara_verification.review.llm.client import ClientError, Completion

EXPERIMENTS = Path(__file__).resolve().parents[1] / "experiments"
PROBE = EXPERIMENTS / "probe"
sys.path.insert(0, str(PROBE))

import probe_build as pb  # noqa: E402
import probe_context as pc  # noqa: E402
import probe_run as pr  # noqa: E402
import probe_score as ps  # noqa: E402

DEV = pb.DEFAULT_SPLIT
MODELS = pb.read_json(PROBE / "models.json")
PINS = {k: (m["repo"], m["revision"], m["file"], m["sha256"])
        for k, m in MODELS.items() if k != "comment"}


# ---------------------------------------------------------------- pins and job

def test_qwen_download_job_uses_the_pins():
    job = (EXPERIMENTS / "minerva" / "prepare-qwen" / "job.sh").read_text("utf-8")
    calls = re.findall(r"^fetch_weights (\S+) (\S+) \\\n\s+(\S+) ([0-9a-f]{64})$", job, re.M)
    assert sorted(calls) == sorted(v for k, v in PINS.items() if k.startswith("qwen"))
    assert len(calls) == 2


def test_gemma_pin_is_the_one_of_reviewer_a():
    job = (EXPERIMENTS / "minerva" / "job.sh").read_text("utf-8")
    assert all(x in job for x in PINS["gemma-3-27b"])


@pytest.mark.parametrize("path", [PROBE / "job.sh",
                                  EXPERIMENTS / "minerva" / "prepare-qwen" / "job.sh"])
def test_job_scripts_are_valid_bash(path):
    subprocess.run(["bash", "-n", str(path)], check=True)


def test_probe_job_serves_like_reviewer_a():
    def args(path):
        text = path.read_text("utf-8")
        return text[text.index("server_args=("):text.index("server_start=$(stamp)")]
    assert args(PROBE / "job.sh") == args(EXPERIMENTS / "minerva" / "job.sh")


# ---------------------------------------------------------------- context

@pytest.mark.parametrize("path", ["v1/test", "dev-ext/holdout/dev", "v1/dev/../test",
                                  "v1", "other/dev"])
def test_other_splits_are_refused(tmp_path, path):
    with pytest.raises(pc.ProbeError):
        pc.check_split(tmp_path / path)


def test_dev_splits_are_accepted(tmp_path):
    for path in ("v1/dev", "dev-ext/tune/dev"):
        pc.check_split(tmp_path / path)


def test_units_are_the_objects_of_dev_scenarios():
    found = pc.units(pc.load_case(DEV, "c-22c335").tara)
    assert set(found) == {"AT-BRK-01-B3", "CSR-BRK-01.2", "AT-BRK-04-B1", "CSR-BRK-04.2"}


def test_positions_are_nine_defects_and_nine_controls():
    found = pb.positions(DEV)
    roles = [p["role"] for p in found]
    assert roles.count("defect") == roles.count("control") == 9
    assert {(p["case_id"], p["object_id"]) for p in found if p["case_id"] == "c-d4ee3a"} == {
        ("c-d4ee3a", "AT-BRK-01-B3")}


def test_context_holds_the_label_evidence_of_every_defect():
    for p in pb.positions(DEV):
        if p["role"] != "defect":
            continue
        case = pc.load_case(DEV, p["case_id"])
        unit = pc.units(case.tara)[p["object_id"]]
        spec = " ".join(pc.spec_excerpt(case.spec_text, unit).split())
        ids = json.dumps(pc.item_excerpt(case.item, unit))
        label = pb.read_json(DEV.parent / "labels" / f"{p['case_id']}.json")
        for e in label["defects"][0]["evidence"]:
            if e["document"] == "functional_specification":
                assert " ".join(e["quote"].split()) in spec, p
            elif e["document"] == "item_definition":
                assert f'"{e["object_id"]}"' in ids, p


# ---------------------------------------------------------------- build

@pytest.fixture
def smoke(tmp_path):
    out, key_dir = tmp_path / "bundle", tmp_path / "key"
    run = pb.build(run_id="t-smoke", model="qwen3.8-27b", plan=pb.smoke_plan("qwen3.8-27b"),
                   plan_name="smoke", split=DEV, out=out, key_dir=key_dir)
    return run, out, key_dir


def test_smoke_bundle(smoke):
    run, out, key_dir = smoke
    requests = pb.read_json(out / "requests.json")
    key = pb.read_json(key_dir / "key.json")["requests"]
    assert run["requests"] == len(requests) == len(key) == 22
    assert sum(k["thinking"] == "on" for k in key.values()) == 13
    assert {p.name for p in out.iterdir()} == {"src", "probe_run.py", "run.json",
                                               "requests.json"}
    for r in requests:
        assert set(r) == {"id", "messages", "params"}
        k = key[r["id"]]
        kwargs = r["params"]["chat_template_kwargs"]
        assert kwargs == {"enable_thinking": k["thinking"] == "on"}
        assert ("response_format" in r["params"]) == k["schema"]
        assert (r["params"]["temperature"] == 0) == (k["sampling"] == "greedy")


def test_bundle_does_not_say_which_position_is_a_defect(smoke):
    _, out, _ = smoke
    text = (out / "requests.json").read_text("utf-8") + (out / "run.json").read_text("utf-8")
    for word in ("defect_id", "control", "operator", "c-a759a0", "c-8abcc3", "c-22c335"):
        assert f'"{word}"' not in text and f"{word}:" not in text
    assert not list(out.rglob("key.json"))


def test_an_existing_run_id_is_refused(smoke, tmp_path):
    _, out, key_dir = smoke
    with pytest.raises(pc.ProbeError):
        pb.build(run_id="t-smoke", model="qwen3.8-27b", plan=pb.smoke_plan("qwen3.8-27b"),
                 plan_name="smoke", split=DEV, out=out, key_dir=key_dir)


def test_gemma_request_matches_its_step_10_config():
    settings = pb.read_json(PROBE / "settings.json")
    params = pb.request_params(settings, "gemma-3-27b", "gemma-3-27b-it", "none", "greedy",
                               295, True)
    config = pb.read_json(pb.VERIFICATION / "configs" / "minerva-gemma3-27b.json")
    assert params["model"] == config["model"]
    assert (params["temperature"], params["seed"]) == (config["temperature"], config["seed"])
    assert set(params) == {"model", "temperature", "seed", "max_tokens", "response_format"}
    with pytest.raises(pc.ProbeError):
        pb.request_params(settings, "gemma-3-27b", "x", "on", "greedy", 295, True)


def test_main_plan_sizes():
    found = pb.positions(DEV)
    assert len(pb.main_plan(found, "off", "greedy", [295], True)) == 18
    assert len(pb.main_plan(found, "on", "official", [295, 296, 297], True)) == 54
    with pytest.raises(pc.ProbeError):
        pb.main_plan(found, "off", "greedy", [295, 296], True)


# ---------------------------------------------------------------- run and score

def completion(content, reasoning="", finish="stop"):
    raw = {"choices": [{"message": {"content": content, "reasoning_content": reasoning},
                        "finish_reason": finish}]}
    return Completion(content=content, raw=raw, latency_s=1.0,
                      usage={"prompt_tokens": 10, "completion_tokens": 5})


class ByIdClient:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def complete(self, messages, *, case_id=None, **params):
        self.calls.append(case_id)
        answer = self.answers[case_id]
        if isinstance(answer, Exception):
            raise answer
        return answer


EMPTY = json.dumps({"analysis": "The object agrees with the documents.", "findings": []})


def u3_answer(object_id="AT-BRK-04-B1", category="unsupported"):
    quote = "The key is derived from the seed with a 16-byte secret"
    return json.dumps({"analysis": "The secret is not documented.", "findings": [{
        "category": category,
        "location": {"scenario_id": "TS-BRK-04", "object_id": object_id,
                     "field": "technical_detail"},
        "claim": "The documents do not state the key algorithm.",
        "evidence": [{"document": "tara", "object_id": "AT-BRK-04-B1",
                      "field": "technical_detail", "quote": quote, "relation": "quote"}]}]})


def test_run_and_score_with_fake_answers(smoke):
    _, out, key_dir = smoke
    key = pb.read_json(key_dir / "key.json")["requests"]
    answers = {}
    for rid, k in key.items():
        reasoning = "Step by step." if k["thinking"] == "on" else ""
        hit = k["case_id"] == "c-a759a0"
        answers[rid] = completion(u3_answer() if hit else EMPTY, reasoning)
    client = ByIdClient(answers)
    requests = pb.read_json(out / "requests.json")
    assert pr.run_requests(requests, client, key_dir / "output") == 0
    assert pr.run_requests(requests, client, key_dir / "output") == 0
    assert len(client.calls) == 22  # the second pass sends nothing again
    rows = ps.score(key_dir)
    full = [r for r in rows if r["arm"][2] == "schema"]
    assert len(rows) == 6 and len(full) == 4
    for r in full:
        assert (r["detected"], r["defects"]) == (1, 2)
        assert (r["controls_with_findings"], r["controls"]) == (0, 2)
        assert (r["invalid"], r["thinking_wrong"], r["repetition_flags"]) == (0, 0, 0)
        assert (r["quotes_resolved"], r["quotes"]) == (1, 1)
    again = pb.read_json(key_dir / "score.json")["repeats"]
    assert len(again) == 2 and all(x["same_content"] and x["same_reasoning"] for x in again)
    assert "c-a759a0" in (key_dir / "report.md").read_text("utf-8")


def test_a_failed_request_is_recorded_and_sent_again(tmp_path):
    requests = [{"id": "r-1", "messages": [], "params": {}}]
    assert pr.run_requests(requests, ByIdClient({"r-1": ClientError("down")}), tmp_path) == 1
    assert "down" in pb.read_json(tmp_path / "responses" / "r-1.json")["error"]
    assert pr.run_requests(requests, ByIdClient({"r-1": completion(EMPTY)}), tmp_path) == 0


POS = {"case_id": "c-a759a0", "object_id": "AT-BRK-04-B1", "role": "defect",
       "defect_id": "d1", "thinking": "on"}


def scored(content, reasoning="Fine.", finish="stop", **pos):
    response = {"error": None, "completion": completion(content, reasoning, finish).to_dict()}
    return ps.score_request({**POS, **pos}, response, DEV)


def test_detection_needs_the_category_and_the_object():
    assert scored(u3_answer())["detected"]
    assert not scored(u3_answer(category="contradiction"))["detected"]
    assert not scored(u3_answer(object_id="CSR-BRK-04.2"))["detected"]


@pytest.mark.parametrize("content", [None, "", "no json", '{"findings": []}', "[]"])
def test_invalid_answers_are_counted_not_repaired(content):
    r = scored(content)
    assert not r["valid"] and not r["detected"] and r["findings"] == []


def test_technical_flags():
    loop = "the brake unit accepts the image and then again " * 20
    assert scored(EMPTY, loop)["repetition_flag"]
    assert scored(EMPTY, finish="length")["repetition_flag"]
    assert not scored(EMPTY)["repetition_flag"]
    assert not scored(EMPTY, reasoning="")["thinking_ok"]
    assert not scored(EMPTY, thinking="off")["thinking_ok"]
    assert scored(EMPTY, reasoning="", thinking="off")["thinking_ok"]
    assert not scored("<think>x</think>" + EMPTY)["thinking_ok"]
    budget = pb.read_json(PROBE / "settings.json")["thinking"]["on"]["reasoning_budget_message"]
    assert ps.BUDGET_MARK in budget and scored(EMPTY, "x" + budget)["budget_stop"]


def test_a_missing_response_is_an_error():
    assert ps.score_request(POS, None, DEV)["error"] == "no response"
