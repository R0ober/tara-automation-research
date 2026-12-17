import json

import pytest

from review_fixtures import finding, make_split, tara
from tara_verification.review.llm import reviewer_a as ra
from tara_verification.review.llm.__main__ import main as review_main
from tara_verification.review.llm.client import ClientError, FakeClient, ModelConfig

CONFIG = ModelConfig(backend="fake", model="fake", context_tokens=100_000,
                     responses_file="unused.json")


@pytest.fixture
def split(tmp_path):
    return make_split(tmp_path / "ds", {"c-aaaaaa": tara(), "c-bbbbbb": tara("COMP-B")})


def config_file(tmp_path, responses, **extra):
    (tmp_path / "responses.json").write_text(json.dumps(responses), "utf-8")
    data = {"backend": "fake", "model": "fake", "context_tokens": 100_000,
            "responses_file": "responses.json", **extra}
    path = tmp_path / "fake.json"
    path.write_text(json.dumps(data), "utf-8")
    return path


# ------------------------------------------------------------ input guard

def test_reviewer_refuses_labels(tmp_path, split):
    labels = tmp_path / "ds" / "labels"
    labels.mkdir()
    with pytest.raises(ra.ReviewerError, match="labels"):
        ra.load_split(labels)
    (tmp_path / "ds" / "manifest.json").write_text("{}", "utf-8")
    with pytest.raises(ra.ReviewerError, match="manifest"):
        ra.load_split(tmp_path / "ds")
    with pytest.raises(ra.ReviewerError, match="labels"):
        ra.load_split(split, tara_file=labels / "c-aaaaaa.json")
    inputs = ra.load_split(split)  # the split itself is fine
    assert list(inputs.cases) == ["c-aaaaaa", "c-bbbbbb"]
    assert set(inputs.hashes) == {"context/item-definition.json",
                                  "context/functional-specification.txt",
                                  "cases/c-aaaaaa/tara.json", "cases/c-bbbbbb/tara.json"}


def test_case_context_overrides_split_context(tmp_path, split):
    own = split / "cases" / "c-aaaaaa"
    (own / "item-definition.json").write_text('{"own": true}', "utf-8")
    (own / "functional-specification.txt").write_text("own spec", "utf-8")
    inputs = ra.load_split(split)
    assert inputs.contexts["c-aaaaaa"] == ra.CaseContext('{"own": true}', "own spec")
    assert inputs.contexts["c-bbbbbb"].spec_text != "own spec"
    assert {"cases/c-aaaaaa/item-definition.json", "context/item-definition.json"} \
        <= set(inputs.hashes)
    client = FakeClient({"c-aaaaaa": '{"findings": []}'})
    ra.review_case("c-aaaaaa", inputs.cases["c-aaaaaa"], inputs, "SYS", CONFIG, client,
                   tmp_path / "case")
    sent = json.dumps(client.calls[0])
    assert "own spec" in sent and '\\"own\\": true' in sent


def test_split_context_is_optional_when_every_case_has_its_own(tmp_path, split):
    for cid in ("c-aaaaaa", "c-bbbbbb"):
        for name in ("item-definition.json", "functional-specification.txt"):
            (split / "cases" / cid / name).write_bytes((split / "context" / name).read_bytes())
    for p in (split / "context").iterdir():
        p.unlink()
    (split / "context").rmdir()
    inputs = ra.load_split(split)
    assert not any(k.startswith("context/") for k in inputs.hashes)


def test_tara_file_case_id_matches_dataset_writer(tmp_path, split):
    from tara_verification.injection.write import case_id_of
    path = tmp_path / "clean.json"
    path.write_text(json.dumps(tara()), "utf-8")
    inputs = ra.load_split(split, tara_file=path)
    assert list(inputs.cases) == [case_id_of(path.read_text("utf-8"))]


def test_unknown_case_ids(split):
    with pytest.raises(ra.ReviewerError, match="unknown case"):
        ra.load_split(split, case_ids=["c-ffffff"])


# ------------------------------------------------------------ request

def test_messages_have_sections():
    messages = ra.build_messages("SYS", '{"a": 1}', "spec", '{"t": 1}')
    assert messages[0] == {"role": "system", "content": "SYS"}
    user = messages[1]["content"]
    assert user.index("=== ITEM DEFINITION (item_definition) ===") < \
        user.index("=== FUNCTIONAL SPECIFICATION (functional_specification) ===") < \
        user.index("=== TARA UNDER REVIEW (tara) ===")


def test_context_limit(tmp_path, split):
    big = "x" * 7000  # 2000 tokens
    messages = ra.build_messages("", big, "", "")
    small = ModelConfig(backend="fake", model="f", context_tokens=2100, max_tokens=500,
                        responses_file="r")
    with pytest.raises(ra.ContextLimitError, match="not truncated"):
        ra.check_context(messages, small)
    # In a run: no request is sent, the case is an error, the documents are intact.
    client = FakeClient({})
    inputs = ra.load_split(split)
    status = ra.review_case("c-aaaaaa", inputs.cases["c-aaaaaa"], inputs, "SYS",
                            ModelConfig(backend="fake", model="f", context_tokens=10,
                                        responses_file="r"),
                            client, tmp_path / "case")
    assert status["status"] == "error" and "ContextLimitError" in status["error"]
    assert client.calls == []


def test_findings_schema_is_self_contained():
    schema = ra.findings_schema()
    assert "$ref" not in json.dumps(schema)
    item = schema["properties"]["findings"]["items"]
    assert item["required"] == ["category", "location", "claim", "evidence"]
    assert item["properties"]["evidence"]["minItems"] == 1
    assert ra.request_params(CONFIG)["response_format"]["type"] == "json_schema"


# ------------------------------------------------------------ parsing

def test_parse_valid():
    r = ra.parse_output(json.dumps({"findings": [finding(), finding("AT-1-ROOT")]}))
    assert r.valid and len(r.findings) == 2 and r.dropped == []
    assert ra.parse_output('{"findings": []}').findings == []


@pytest.mark.parametrize("text", [None, "", "I found nothing.", "[]", '{"result": []}',
                                  '{"findings": {}}', '{"findings": [{"category": "x"}]}'])
def test_parse_invalid(text):
    r = ra.parse_output(text)
    assert not r.valid and r.findings == []


def test_parse_partial():
    bad_category = finding(category="wrong")
    no_evidence = {**finding(), "evidence": []}
    extra_key = {**finding(), "severity": "high"}
    r = ra.parse_output(json.dumps({"findings": [bad_category, finding(), no_evidence,
                                                 extra_key]}))
    assert r.valid and len(r.findings) == 1
    assert [d["index"] for d in r.dropped] == [0, 2, 3]
    assert "unknown category 'wrong'" in r.dropped[0]["problems"]


def test_parse_fenced():
    body = json.dumps({"findings": [finding()]})
    for text in (f"```json\n{body}\n```", f"```\n{body}\n```", f"  ```json {body}```  "):
        r = ra.parse_output(text)
        assert r.valid and len(r.findings) == 1, text


# ------------------------------------------------------------ retry and records

def test_retry_once(tmp_path, split):
    inputs = ra.load_split(split)
    good = json.dumps({"findings": [finding()]})
    client = FakeClient({"c-aaaaaa": ["not json", good], "c-bbbbbb": ["nope", "still no"]})
    s1 = ra.review_case("c-aaaaaa", inputs.cases["c-aaaaaa"], inputs, "SYS", CONFIG,
                        client, tmp_path / "a")
    s2 = ra.review_case("c-bbbbbb", inputs.cases["c-bbbbbb"], inputs, "SYS", CONFIG,
                        client, tmp_path / "b")
    assert (s1["status"], s1["model_calls"], s1["retried"]) == ("ok", 2, True)
    assert (s2["status"], s2["model_calls"]) == ("invalid_output", 2)
    retry = client.calls[1]["messages"]
    assert [m["role"] for m in retry] == ["system", "user", "assistant", "user"]
    assert "could not be used" in retry[-1]["content"]
    assert len(json.loads((tmp_path / "a/request.json").read_text())["requests"]) == 2
    assert len(json.loads((tmp_path / "a/response.json").read_text())["responses"]) == 2
    invalid = json.loads((tmp_path / "b/findings.json").read_text())
    assert invalid["findings"] == [] and invalid["invalid_output"]


def test_client_error_is_recorded(tmp_path, split):
    class Broken:
        def complete(self, messages, *, case_id=None, **params):
            raise ClientError("HTTP 401: denied")
    inputs = ra.load_split(split)
    s = ra.review_case("c-aaaaaa", inputs.cases["c-aaaaaa"], inputs, "SYS", CONFIG,
                       Broken(), tmp_path / "a")
    assert s["status"] == "error" and "401" in s["error"]


def test_cli_run_and_resume(tmp_path, split):
    cfg = config_file(tmp_path, {"c-aaaaaa": {"findings": [finding()]},
                                 "c-bbbbbb": "garbage"})
    runs = tmp_path / "runs"
    args = ["--split-dir", str(split), "--config", str(cfg), "--run-id", "r1",
            "--runs-dir", str(runs)]
    assert review_main(args) == 0
    run = runs / "r1"
    for f in ("config.json", "summary.json", "prompt/reviewer_a.system.txt"):
        assert (run / f).is_file()
    for f in ("request.json", "response.json", "findings.json", "evidence.json",
              "status.json"):
        assert (run / "cases/c-aaaaaa" / f).is_file()
    config = json.loads((run / "config.json").read_text())
    assert config["prompt"]["sha256"] == ra.sha256_text(ra.load_prompt())
    assert config["input_hashes"]["cases/c-aaaaaa/tara.json"]
    assert config["code"]["commit"]
    summary = json.loads((run / "summary.json").read_text())
    assert summary["status_counts"] == {"ok": 1, "invalid_output": 1, "error": 0}

    assert review_main(args) == 2  # existing run without --resume
    kept = (run / "cases/c-aaaaaa/status.json").stat().st_mtime_ns
    assert review_main(args + ["--resume"]) == 0
    assert (run / "cases/c-aaaaaa/status.json").stat().st_mtime_ns == kept
    assert len(json.loads((run / "config.json").read_text())["resumed_at"]) == 1


def test_resume_refuses_changed_config(tmp_path, split):
    runs = tmp_path / "runs"
    cfg = config_file(tmp_path, {})
    args = ["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
            "--runs-dir", str(runs)]
    assert review_main(args) == 0
    config_file(tmp_path, {}, temperature=0.5)
    assert review_main(args + ["--resume"]) == 2


# ------------------------------------------------------------ run-time base_url

def test_load_config_base_url_override(tmp_path):
    from tara_verification.review.llm.client import ConfigError, load_config
    path = tmp_path / "c.json"
    path.write_text(json.dumps({"backend": "openai", "model": "m", "context_tokens": 10}),
                    "utf-8")
    with pytest.raises(ConfigError, match="base_url"):
        load_config(path)  # the openai backend needs one from somewhere
    config, raw = load_config(path, base_url="http://127.0.0.1:4321/v1")
    assert config.base_url == "http://127.0.0.1:4321/v1"
    assert "base_url" not in raw  # the raw file content is recorded unchanged
    with pytest.raises(ConfigError, match="empty"):
        load_config(path, base_url=" ")


@pytest.mark.parametrize("cli, env, expected, source", [
    (["--base-url", "http://cli:1/v1"], "http://env:2/v1", "http://cli:1/v1", "--base-url"),
    ([], "http://env:2/v1", "http://env:2/v1", "TARA_LLM_BASE_URL"),
    ([], None, None, None),
])
def test_cli_base_url_override_is_recorded(tmp_path, split, monkeypatch, cli, env,
                                           expected, source):
    if env is None:
        monkeypatch.delenv("TARA_LLM_BASE_URL", raising=False)
    else:
        monkeypatch.setenv("TARA_LLM_BASE_URL", env)
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
                        "--runs-dir", str(runs), *cli]) == 0
    record = json.loads((runs / "r/config.json").read_text())
    assert record["model_config_resolved"]["base_url"] == expected
    if source is None:
        assert record["model_config_overrides"] == {}
    else:
        assert record["model_config_overrides"] == {
            "base_url": {"value": expected, "source": source}}
    assert "base_url" not in record["model_config"]


def test_resume_allows_a_new_base_url(tmp_path, split):
    # A resumed job gets a new llama-server port; that must not block --resume.
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    args = ["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
            "--runs-dir", str(runs)]
    assert review_main(args + ["--base-url", "http://h:1/v1"]) == 0
    assert review_main(args + ["--base-url", "http://h:2/v1", "--resume"]) == 0
    record = json.loads((runs / "r/config.json").read_text())
    assert record["model_config_overrides"]["base_url"]["value"] == "http://h:2/v1"


# ------------------------------------------------------------ token counts

class UsageClient:
    """Returns preset (content, usage, finish_reason) per call, like a real server."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)

    def complete(self, messages, *, case_id=None, **params):
        from tara_verification.review.llm.client import Completion
        content, usage, finish = self.outcomes.pop(0)
        body = {"choices": [{"message": {"content": content}, "finish_reason": finish}],
                "usage": usage}
        return Completion(content=content, raw=body, usage=usage, latency_s=1.5)


def test_status_records_server_token_counts_per_call(tmp_path, split):
    inputs = ra.load_split(split)
    good = json.dumps({"findings": [finding()]})
    client = UsageClient([
        ("not json", {"prompt_tokens": 900, "completion_tokens": 5}, "stop"),
        (good, {"prompt_tokens": 930, "completion_tokens": 120}, "stop"),
    ])
    s = ra.review_case("c-aaaaaa", inputs.cases["c-aaaaaa"], inputs, "SYS", CONFIG,
                       client, tmp_path / "a")
    assert s["usage"] == {"prompt_tokens": 1830, "completion_tokens": 125,
                          "estimated": False}
    first, second = s["calls"]
    assert first["estimated_input_tokens"] == s["estimated_input_tokens"]
    assert second["estimated_input_tokens"] > first["estimated_input_tokens"]  # retry is longer
    assert (first["prompt_tokens"], first["completion_tokens"]) == (900, 5)
    assert (second["prompt_tokens"], second["completion_tokens"]) == (930, 120)
    assert first["finish_reason"] == "stop" and first["usage_estimated"] is False
    assert json.loads((tmp_path / "a/status.json").read_text())["calls"] == s["calls"]


def test_missing_usage_is_none_not_zero(tmp_path, split):
    inputs = ra.load_split(split)
    client = UsageClient([('{"findings": []}', None, "stop")])
    s = ra.review_case("c-aaaaaa", inputs.cases["c-aaaaaa"], inputs, "SYS", CONFIG,
                       client, tmp_path / "a")
    assert s["calls"][0]["prompt_tokens"] is None
    assert s["calls"][0]["completion_tokens"] is None


def test_summary_aggregates_tokens(tmp_path, split):
    inputs = ra.load_split(split)
    run = tmp_path / "run"
    client = UsageClient([
        ('{"findings": []}', {"prompt_tokens": 1000, "completion_tokens": 50}, "stop"),
        ('{"findings": []}', {"prompt_tokens": 1200, "completion_tokens": 70}, "stop"),
    ])
    for cid in inputs.cases:
        ra.review_case(cid, inputs.cases[cid], inputs, "SYS", CONFIG, client,
                       run / "cases" / cid)
    tokens = ra.summarize(run, list(inputs.cases))["tokens"]
    estimate = sum(json.loads((run / "cases" / c / "status.json").read_text())
                   ["estimated_input_tokens"] for c in inputs.cases)
    assert tokens["server_counted"] is True
    assert (tokens["prompt_tokens"], tokens["completion_tokens"]) == (2200, 120)
    assert tokens["estimated_input_tokens"] == estimate
    assert tokens["prompt_to_estimate_ratio"] == round(2200 / estimate, 4)
    assert tokens["mean_prompt_tokens_per_case"] == 1100.0
    assert tokens["mean_completion_tokens_per_case"] == 60.0
    assert (tokens["max_prompt_tokens"], tokens["max_completion_tokens"]) == (1200, 70)
    assert (tokens["calls_with_usage"], tokens["calls_without_usage"]) == (2, 0)


def test_summary_marks_fake_counts_as_not_server_counted(tmp_path, split):
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
                        "--runs-dir", str(runs)]) == 0
    tokens = json.loads((runs / "r/summary.json").read_text())["tokens"]
    assert tokens["server_counted"] is False and tokens["calls_with_usage"] == 2


# ------------------------------------------------------------ truncation

def call(prompt, completion, estimate, estimated=False):
    return {"estimated_input_tokens": estimate, "prompt_tokens": prompt,
            "completion_tokens": completion, "usage_estimated": estimated,
            "finish_reason": "stop", "latency_s": 0.0}


@pytest.mark.parametrize("calls, flagged", [
    ([call(23000, 800, 23700)], []),                        # close to the estimate
    ([call(18960, 800, 23700)], []),                        # exactly 80 %: not below
    ([call(18959, 800, 23700)], ["call 1: prompt_tokens 18959 < 80%"]),
    ([call(30000, 2768, 30000)], ["call 1: prompt_tokens + completion_tokens = 32768 >= "]),
    ([call(30000, 2767, 30000)], []),
    ([call(100, 10, 23700, estimated=True)], []),           # fake counts are not checked
    ([call(None, None, 23700)], []),                        # no usage: nothing to check
    ([call(23000, 5, 23700), call(9000, 5, 24000)], ["call 2: "]),  # the retry call
    ([{**call(20000, 8192, 20500), "finish_reason": "length"}],      # output hit max_tokens
     ["call 1: finish_reason length"]),
    ([{**call(None, None, 20500), "finish_reason": "length"}], ["call 1: finish_reason"]),
    ([{**call(100, 10, 23700, estimated=True), "finish_reason": "length"}],
     ["call 1: finish_reason"]),
    ([{**call(20000, 8192, 20500), "finish_reason": "length"}, call(20000, 900, 20500)],
     []),                                                   # retried: the retry is whole
])
def test_truncation_reasons(calls, flagged):
    reasons = ra.truncation_reasons(calls, 32768)
    assert len(reasons) == len(flagged)
    for r, prefix in zip(reasons, flagged):
        assert r.startswith(prefix)


def test_case_and_summary_flag_suspected_truncation(tmp_path, split):
    inputs = ra.load_split(split)
    run = tmp_path / "run"
    config = ModelConfig(backend="fake", model="fake", context_tokens=2000,
                         responses_file="unused.json")
    client = UsageClient([
        ('{"findings": []}', {"prompt_tokens": 1, "completion_tokens": 5}, "stop"),
        ('{"findings": []}', {"prompt_tokens": 1990, "completion_tokens": 10}, "length"),
    ])
    statuses = {cid: ra.review_case(cid, inputs.cases[cid], inputs, "SYS", config, client,
                                    run / "cases" / cid) for cid in inputs.cases}
    a, b = statuses["c-aaaaaa"], statuses["c-bbbbbb"]
    assert a["suspected_truncation"] and "< 80%" in a["truncation_reasons"][0]
    assert b["suspected_truncation"] and [r.split(": ", 1)[1].split()[0] for r in
                                          b["truncation_reasons"]] == ["finish_reason",
                                                                       "prompt_tokens"]
    assert ">= context_tokens 2000" in b["truncation_reasons"][1]
    assert a["status"] == "ok"  # the flag does not change the status
    summary = ra.summarize(run, list(inputs.cases))
    assert summary["suspected_truncation_cases"] == ["c-aaaaaa", "c-bbbbbb"]


def test_fake_run_has_no_suspected_truncation(tmp_path, split):
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
                        "--runs-dir", str(runs)]) == 0
    summary = json.loads((runs / "r/summary.json").read_text())
    assert summary["suspected_truncation_cases"] == []


# ------------------------------------------------------------ runtime info

RUNTIME = {
    "model": {"file": "f94c25af-gemma-3-27b-it-Q4_K_M.gguf", "repo": "ggml-org/x",
              "revision": "f94c25af", "sha256": "edc9" * 16},
    "llama_image": {"file": "llama-cli-b12648-cuda.sif",
                    "source": "docker://ghcr.io/ggml-org/llama.cpp@sha256:6644",
                    "sha256": "ab" * 32},
    "gpu": {"name": "NVIDIA L40S", "memory_total": "46068 MiB"},
    "server_args": ["serve", "--ctx-size", "32768", "--parallel", "1", "--port", "41234"],
}


def runtime_file(tmp_path, data, name="runtime.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), "utf-8")
    return path


def test_runtime_info_is_recorded(tmp_path, split):
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
                        "--runs-dir", str(runs),
                        "--runtime-info", str(runtime_file(tmp_path, RUNTIME))]) == 0
    assert json.loads((runs / "r/config.json").read_text())["runtime"] == RUNTIME


def test_runtime_info_absent_is_null(tmp_path, split):
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
                        "--runs-dir", str(runs)]) == 0
    assert json.loads((runs / "r/config.json").read_text())["runtime"] is None


@pytest.mark.parametrize("change, message", [
    (lambda d: d.pop("gpu"), "missing 'gpu'"),
    (lambda d: d["model"].pop("sha256"), "missing model.sha256"),
    (lambda d: d["llama_image"].update(source=""), "missing llama_image.source"),
    (lambda d: d.update(server_args=[]), "missing 'server_args'"),
])
def test_incomplete_runtime_info_is_refused(tmp_path, split, change, message):
    data = json.loads(json.dumps(RUNTIME))
    change(data)
    with pytest.raises(ra.ReviewerError, match=message):
        ra.load_runtime_info(runtime_file(tmp_path, data))
    cfg = config_file(tmp_path, {})
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
                        "--runs-dir", str(tmp_path / "runs"),
                        "--runtime-info", str(runtime_file(tmp_path, data))]) == 2
    assert not (tmp_path / "runs/r").exists()


def test_resume_keeps_first_runtime_and_appends_later_ones(tmp_path, split):
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    args = ["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
            "--runs-dir", str(runs)]
    assert review_main(args + ["--runtime-info", str(runtime_file(tmp_path, RUNTIME))]) == 0
    second = {**RUNTIME, "gpu": {"name": "NVIDIA L4"}, "server_args": ["--port", "50000"]}
    assert review_main(args + ["--resume", "--runtime-info",
                               str(runtime_file(tmp_path, second, "r2.json"))]) == 0
    record = json.loads((runs / "r/config.json").read_text())
    assert record["runtime"] == RUNTIME and record["runtime_resumed"] == [second]


@pytest.mark.parametrize("key", ["model", "llama_image"])
def test_resume_refuses_another_model_or_image(tmp_path, split, key):
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    args = ["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
            "--runs-dir", str(runs)]
    assert review_main(args + ["--runtime-info", str(runtime_file(tmp_path, RUNTIME))]) == 0
    other = json.loads(json.dumps(RUNTIME))
    other[key]["sha256"] = "00" * 32
    assert review_main(args + ["--resume", "--runtime-info",
                               str(runtime_file(tmp_path, other, "r2.json"))]) == 2


# ------------------------------------------------------------ prompt versions

def test_prompt_versions_map_to_files():
    assert ra.prompt_path().name == "reviewer_a.system.txt"
    assert ra.prompt_path("v1") == ra.prompt_path()
    assert ra.prompt_path("v2").name == "reviewer_a.v2.system.txt"
    assert ra.load_prompt("v2") != ra.load_prompt("v1")
    with pytest.raises(ra.ReviewerError, match="unknown prompt version"):
        ra.prompt_path("v9")


@pytest.mark.parametrize("version", ["v1", "v2"])
def test_cli_prompt_version_is_sent_and_recorded(tmp_path, split, version):
    cfg = config_file(tmp_path, {"c-aaaaaa": {"findings": []}, "c-bbbbbb": {"findings": []}})
    runs = tmp_path / "runs"
    extra = [] if version == "v1" else ["--prompt-version", version]
    assert review_main(["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
                        "--runs-dir", str(runs), *extra]) == 0
    run = runs / "r"
    text = ra.load_prompt(version)
    config = json.loads((run / "config.json").read_text())
    assert config["prompt"]["version"] == version
    assert config["prompt"]["sha256"] == ra.sha256_text(text)
    assert (run / config["prompt"]["path"]).read_text("utf-8") == text
    request = json.loads((run / "cases/c-aaaaaa/request.json").read_text())
    assert request["requests"][0]["messages"][0] == {"role": "system", "content": text}


def test_resume_refuses_another_prompt_version(tmp_path, split):
    cfg = config_file(tmp_path, {})
    args = ["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
            "--runs-dir", str(tmp_path / "runs")]
    assert review_main(args) == 0
    assert review_main(args + ["--resume", "--prompt-version", "v2"]) == 2
    assert review_main(args + ["--resume", "--prompt-version", "v1"]) == 0


def test_resume_accepts_a_run_recorded_before_prompt_versions(tmp_path, split):
    cfg = config_file(tmp_path, {})
    runs = tmp_path / "runs"
    args = ["--split-dir", str(split), "--config", str(cfg), "--run-id", "r",
            "--runs-dir", str(runs)]
    assert review_main(args) == 0
    path = runs / "r" / "config.json"
    old = json.loads(path.read_text())
    del old["prompt"]["version"]
    path.write_text(json.dumps(old))
    assert review_main(args + ["--resume"]) == 0
    assert review_main(args + ["--resume", "--prompt-version", "v2"]) == 2


def test_prompt_file_records_no_version(tmp_path, split):
    custom = tmp_path / "custom.system.txt"
    custom.write_text("CUSTOM", "utf-8")
    import dataclasses
    responses = tmp_path / "responses.json"
    responses.write_text("{}", "utf-8")
    config = dataclasses.replace(CONFIG, responses_file=str(responses))
    inputs = ra.load_split(split)
    client = FakeClient({"c-aaaaaa": '{"findings": []}', "c-bbbbbb": '{"findings": []}'})
    ra.run_review(inputs=inputs, config=config, config_raw={}, config_path=custom,
                  client=client, run_dir=tmp_path / "run", prompt_file=custom,
                  prompt_version="v2")
    config = json.loads((tmp_path / "run" / "config.json").read_text())
    assert config["prompt"]["version"] is None
    assert config["prompt"]["sha256"] == ra.sha256_text("CUSTOM")
