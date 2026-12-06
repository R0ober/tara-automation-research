import io
import json
import urllib.error

import pytest

from tara_verification.review.llm.client import (
    ClientError, ConfigError, FakeClient, ModelConfig, OpenAIClient, load_config, make_client,
)

MSGS = [{"role": "user", "content": "hello"}]


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_text(json.dumps(data), "utf-8")
    return p


def test_load_example_config(repo):
    config, raw = load_config(repo / "verification/configs/example.json")
    assert config.backend == "openai" and raw["backend"] == "openai"
    assert "model" in config.sampling_params()
    assert "top_p" not in config.sampling_params()  # None is omitted


def test_load_fake_config_resolves_responses_file(repo):
    config, _ = load_config(repo / "verification/configs/fake.json")
    assert config.backend == "fake"
    assert config.responses_file.endswith("configs/fake-responses.v0.json")
    assert isinstance(make_client(config), FakeClient)


@pytest.mark.parametrize("data, message", [
    ({"model": "m", "context_tokens": 10}, "backend"),
    ({"backend": "x", "model": "m", "context_tokens": 10}, "backend must be"),
    ({"backend": "openai", "model": "m", "context_tokens": 10}, "base_url"),
    ({"backend": "fake", "model": "m", "context_tokens": 10}, "responses_file"),
    ({"backend": "fake", "model": "m", "context_tokens": 10, "responses_file": "r.json",
      "api_key": "secret"}, "unknown config fields"),
    ({"backend": "fake", "model": "m", "context_tokens": 10, "responses_file": "r.json",
      "response_format": "xml"}, "response_format"),
])
def test_bad_config(tmp_path, data, message):
    with pytest.raises(ConfigError, match=message):
        load_config(write(tmp_path, "c.json", data))


def test_fake_client_values():
    fake = FakeClient({"a": "raw text", "b": {"findings": []}, "c": ["first", "second"]})
    assert fake.complete(MSGS, case_id="a").content == "raw text"
    assert json.loads(fake.complete(MSGS, case_id="b").content) == {"findings": []}
    assert [fake.complete(MSGS, case_id="c").content for _ in range(3)] == \
        ["first", "second", "second"]
    assert fake.complete(MSGS, case_id="missing").content == '{"findings": []}'
    assert len(fake.calls) == 6


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(code, body=b"{}", headers=None):
    return urllib.error.HTTPError("http://x", code, "err", headers or {}, io.BytesIO(body))


def scripted(outcomes, seen):
    def opener(req, timeout):
        seen.append(json.loads(req.data))
        out = outcomes.pop(0)
        if isinstance(out, Exception):
            raise out
        return FakeResponse(json.dumps(out).encode())
    return opener


OK_BODY = {"choices": [{"message": {"content": "{}"}}], "usage": {"prompt_tokens": 3}}
CONFIG = ModelConfig(backend="openai", model="m", context_tokens=100,
                     base_url="http://host:1", max_retries=2, backoff_s=1.0)


def test_openai_url_and_success():
    seen, sleeps = [], []
    client = OpenAIClient(CONFIG, sleep=sleeps.append, opener=scripted([OK_BODY], seen))
    assert client.url == "http://host:1/v1/chat/completions"
    result = client.complete(MSGS, model="m", temperature=0)
    assert result.content == "{}" and result.usage == {"prompt_tokens": 3}
    assert seen[0] == {"messages": MSGS, "model": "m", "temperature": 0}
    assert sleeps == []


def test_openai_retries_5xx_with_backoff():
    seen, sleeps = [], []
    outcomes = [http_error(503), urllib.error.URLError("down"), OK_BODY]
    client = OpenAIClient(CONFIG, sleep=sleeps.append, opener=scripted(outcomes, seen))
    assert client.complete(MSGS).attempts == 3
    assert sleeps == [1.0, 2.0]


def test_openai_gives_up_after_max_retries():
    client = OpenAIClient(CONFIG, sleep=lambda s: None,
                          opener=scripted([http_error(500)] * 3, []))
    with pytest.raises(ClientError, match="3 attempts"):
        client.complete(MSGS)


@pytest.mark.parametrize("code", [408, 429])
def test_openai_retries_timeout_and_rate_limit(code):
    seen, sleeps = [], []
    client = OpenAIClient(CONFIG, sleep=sleeps.append,
                          opener=scripted([http_error(code), OK_BODY], seen))
    assert client.complete(MSGS).attempts == 2
    assert sleeps == [1.0]


@pytest.mark.parametrize("value, wait", [("7", 7.0), ("0.5", 1.0), ("9999", 120.0),
                                         ("Wed, 21 Oct 2026 07:28:00 GMT", 1.0)])
def test_openai_honours_retry_after(value, wait):
    sleeps = []
    client = OpenAIClient(CONFIG, sleep=sleeps.append,
                          opener=scripted([http_error(429, headers={"Retry-After": value}),
                                           OK_BODY], []))
    client.complete(MSGS)
    assert sleeps == [wait]


def test_openai_gives_up_on_persistent_rate_limit():
    client = OpenAIClient(CONFIG, sleep=lambda s: None,
                          opener=scripted([http_error(429)] * 3, []))
    with pytest.raises(ClientError, match="3 attempts.*HTTP 429"):
        client.complete(MSGS)


def test_openai_does_not_retry_4xx():
    seen = []
    client = OpenAIClient(CONFIG, sleep=lambda s: None, opener=scripted([http_error(401)], seen))
    with pytest.raises(ClientError, match="401"):
        client.complete(MSGS)
    assert len(seen) == 1


@pytest.mark.parametrize("body", [
    b'{"error": {"message": "response_format is not supported"}}',
    b'{"error": "Unsupported JSON_SCHEMA in request"}',
])
def test_openai_falls_back_without_response_format(body):
    seen = []
    client = OpenAIClient(CONFIG, sleep=lambda s: None,
                          opener=scripted([http_error(400, body), OK_BODY], seen))
    result = client.complete(MSGS, response_format={"type": "json_object"})
    assert result.response_format_fallback
    assert "response_format" in seen[0] and "response_format" not in seen[1]


def test_other_400_is_an_error_without_fallback():
    seen = []
    body = b'{"error": {"message": "the request exceeds the available context size"}}'
    client = OpenAIClient(CONFIG, sleep=lambda s: None,
                          opener=scripted([http_error(400, body), OK_BODY], seen))
    with pytest.raises(ClientError, match="context size"):
        client.complete(MSGS, response_format={"type": "json_object"})
    assert len(seen) == 1


def test_400_without_response_format_in_request_is_an_error():
    seen = []
    body = b'{"error": "response_format is not supported"}'
    client = OpenAIClient(CONFIG, sleep=lambda s: None,
                          opener=scripted([http_error(400, body)], seen))
    with pytest.raises(ClientError):
        client.complete(MSGS)
    assert len(seen) == 1


def test_other_400_is_recorded_as_case_error(tmp_path):
    from review_fixtures import make_split, tara
    from tara_verification.review.llm import reviewer_a as ra
    split = make_split(tmp_path / "ds", {"c-aaaaaa": tara()})
    inputs = ra.load_split(split)
    config = ModelConfig(backend="openai", model="m", context_tokens=100_000,
                         base_url="http://host:1", response_format="json_object")
    client = OpenAIClient(config, sleep=lambda s: None,
                          opener=scripted([http_error(400, b'{"error": "bad model"}')], []))
    status = ra.review_case("c-aaaaaa", inputs.cases["c-aaaaaa"], inputs, "SYS", config,
                            client, tmp_path / "case")
    assert status["status"] == "error" and "bad model" in status["error"]
    assert status["response_format_fallback"] is False


def test_openai_api_key_from_env(monkeypatch):
    config = ModelConfig(backend="openai", model="m", context_tokens=1, base_url="http://h/v1",
                         api_key_env="TEST_REVIEWER_KEY")
    monkeypatch.delenv("TEST_REVIEWER_KEY", raising=False)
    with pytest.raises(ConfigError, match="TEST_REVIEWER_KEY"):
        OpenAIClient(config)
    monkeypatch.setenv("TEST_REVIEWER_KEY", "k")
    headers = []

    def opener(req, timeout):
        headers.append(req.get_header("Authorization"))
        return FakeResponse(json.dumps(OK_BODY).encode())
    OpenAIClient(config, opener=opener).complete(MSGS)
    assert headers == ["Bearer k"]


@pytest.mark.parametrize("body", [
    b'{"error": {"code": 400, "message": "the request exceeds the available context size, '
    b'try increasing it", "type": "exceed_context_size_error", "n_prompt_tokens": 40000, '
    b'"n_ctx": 32768}}',
    b'{"error": {"message": "This model\'s maximum context length is 32768 tokens"}}',
])
def test_context_exceeded_is_a_named_error(body):
    from tara_verification.review.llm.client import ContextExceededError
    seen = []
    client = OpenAIClient(CONFIG, sleep=lambda s: None,
                          opener=scripted([http_error(400, body)], seen))
    with pytest.raises(ContextExceededError, match="exceeds the model context"):
        client.complete(MSGS, response_format={"type": "json_object"})
    assert len(seen) == 1  # neither retried nor sent again without response_format


def test_context_exceeded_after_response_format_fallback():
    from tara_verification.review.llm.client import ContextExceededError
    rejected = b'{"error": "response_format is not supported"}'
    too_big = b'{"error": {"type": "exceed_context_size_error"}}'
    client = OpenAIClient(CONFIG, sleep=lambda s: None,
                          opener=scripted([http_error(400, rejected),
                                           http_error(400, too_big)], []))
    with pytest.raises(ContextExceededError):
        client.complete(MSGS, response_format={"type": "json_object"})


def test_context_exceeded_is_recorded_as_case_error(tmp_path):
    from review_fixtures import make_split, tara
    from tara_verification.review.llm import reviewer_a as ra
    split = make_split(tmp_path / "ds", {"c-aaaaaa": tara()})
    inputs = ra.load_split(split)
    config = ModelConfig(backend="openai", model="m", context_tokens=100_000,
                         base_url="http://host:1", response_format="none")
    body = b'{"error": {"type": "exceed_context_size_error", "n_ctx": 32768}}'
    client = OpenAIClient(config, sleep=lambda s: None,
                          opener=scripted([http_error(400, body)], []))
    status = ra.review_case("c-aaaaaa", inputs.cases["c-aaaaaa"], inputs, "SYS", config,
                            client, tmp_path / "case")
    assert status["status"] == "error"
    assert status["error"].startswith("ContextExceededError: ")
    assert "n_ctx" in status["error"]
