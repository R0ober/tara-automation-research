"""Model clients for the LLM reviewer.

A client has one method, complete(messages, *, case_id=None, **params), and
returns a Completion. Two backends exist:

- "openai": an OpenAI-compatible /v1/chat/completions endpoint, called with
  urllib.request. Network errors and HTTP 5xx are retried with exponential
  backoff; HTTP 4xx is not retried. An HTTP 400 whose error body names
  response_format or json_schema is sent once more without response_format.
- "fake": no network. Responses come from a JSON file that maps a case ID to a
  response. Tests and command-line demos use it.

The model, context size and sampling parameters are not chosen here. They come
from a JSON config file (see configs/example.json).
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

BACKENDS = ("openai", "fake")
RESPONSE_FORMATS = ("json_schema", "json_object", "none")
# Returned by the fake backend for a case that has no preset response.
FAKE_DEFAULT = '{"findings": []}'


class ConfigError(Exception):
    """The model config is missing, invalid or incomplete."""


class ClientError(Exception):
    """The model call failed and will not be retried."""


class ContextExceededError(ClientError):
    """The server refused the request because it does not fit its context."""


@dataclass(frozen=True)
class ModelConfig:
    backend: str
    model: str
    context_tokens: int
    base_url: str | None = None
    api_key_env: str | None = None
    temperature: float | None = None
    top_p: float | None = None
    seed: int | None = None
    max_tokens: int | None = None
    timeout_s: float = 600.0
    response_format: str = "json_schema"
    max_retries: int = 3
    backoff_s: float = 2.0
    responses_file: str | None = None  # fake backend only; relative to the config file

    def to_dict(self) -> dict:
        return asdict(self)

    def sampling_params(self) -> dict:
        """Request parameters taken from the config. None values are omitted."""
        params = {"model": self.model, "temperature": self.temperature, "top_p": self.top_p,
                  "seed": self.seed, "max_tokens": self.max_tokens}
        return {k: v for k, v in params.items() if v is not None}


def load_config(path: Path, *, base_url: str | None = None) -> tuple[ModelConfig, dict]:
    """Read and check a model config. Return the config and the raw JSON.

    base_url, if given, replaces the file's base_url before the check (a
    llama-server port is only known at run time). The raw JSON is unchanged."""
    try:
        raw = json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read model config {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: the config must be a JSON object")
    known = set(ModelConfig.__dataclass_fields__)
    unknown = sorted(set(raw) - known - {"comment"})
    if unknown:
        raise ConfigError(f"{path}: unknown config fields {unknown}")
    values = {k: v for k, v in raw.items() if k in known}
    for required in ("backend", "model", "context_tokens"):
        if values.get(required) is None:
            raise ConfigError(f"{path}: missing {required!r}")
    if values.get("responses_file") is not None:
        values["responses_file"] = str((Path(path).parent / values["responses_file"]).resolve())
    if base_url is not None:
        if not base_url.strip():
            raise ConfigError("the base_url override is empty")
        values["base_url"] = base_url.strip()
    config = ModelConfig(**values)
    _check(config, path)
    return config, raw


def _check(c: ModelConfig, path: Path) -> None:
    if c.backend not in BACKENDS:
        raise ConfigError(f"{path}: backend must be one of {BACKENDS}, got {c.backend!r}")
    if c.response_format not in RESPONSE_FORMATS:
        raise ConfigError(f"{path}: response_format must be one of {RESPONSE_FORMATS}")
    if not isinstance(c.context_tokens, int) or c.context_tokens <= 0:
        raise ConfigError(f"{path}: context_tokens must be a positive integer")
    if c.max_retries < 0:
        raise ConfigError(f"{path}: max_retries must be >= 0")
    if c.backend == "openai" and not c.base_url:
        raise ConfigError(f"{path}: the openai backend needs base_url")
    if c.backend == "fake" and not c.responses_file:
        raise ConfigError(f"{path}: the fake backend needs responses_file")


@dataclass
class Completion:
    """One model answer. raw is the full response body, recorded unchanged."""
    content: str | None
    raw: Any
    usage: dict | None = None
    latency_s: float = 0.0
    attempts: int = 1
    response_format_fallback: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


class ModelClient(Protocol):
    def complete(self, messages: list[dict], *, case_id: str | None = None,
                 **params: Any) -> Completion: ...


def content_of(body: Any) -> str | None:
    """Message text of an OpenAI-style chat completion body, or None."""
    try:
        return body["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        return None


class OpenAIClient:
    """OpenAI-compatible chat completions over urllib.request."""

    def __init__(self, config: ModelConfig, *, sleep: Callable[[float], None] = time.sleep,
                 opener: Callable[..., Any] = urllib.request.urlopen):
        self.config = config
        self._sleep = sleep
        self._open = opener
        self._api_key = None
        if config.api_key_env:
            self._api_key = os.environ.get(config.api_key_env)
            if not self._api_key:
                raise ConfigError(f"environment variable {config.api_key_env} is not set")

    @property
    def url(self) -> str:
        base = self.config.base_url.rstrip("/")
        if not base.endswith("/v1"):
            base += "/v1"
        return base + "/chat/completions"

    def complete(self, messages: list[dict], *, case_id: str | None = None,
                 **params: Any) -> Completion:
        payload = {"messages": messages, **params}
        start = time.monotonic()
        try:
            body, attempts = self._post(payload)
            fallback = False
        except _HTTPStatus as exc:
            # A server that rejects response_format gets the same request without it.
            # Any other HTTP 400 is an error.
            if exceeds_context(exc.detail):
                raise _context_error(exc) from exc
            if not (exc.status == 400 and "response_format" in payload
                    and rejects_response_format(exc.detail)):
                raise ClientError(str(exc)) from exc
            payload = {k: v for k, v in payload.items() if k != "response_format"}
            try:
                body, attempts = self._post(payload)
            except _HTTPStatus as exc2:
                if exceeds_context(exc2.detail):
                    raise _context_error(exc2) from exc2
                raise ClientError(f"{exc2} (also failed without response_format)") from exc2
            fallback = True
        return Completion(content=content_of(body), raw=body, usage=body.get("usage"),
                          latency_s=time.monotonic() - start, attempts=attempts,
                          response_format_fallback=fallback)

    def _post(self, payload: dict) -> tuple[dict, int]:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        attempt = 0
        while True:
            attempt += 1
            req = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
            wait = self.config.backoff_s * 2 ** (attempt - 1)
            try:
                with self._open(req, timeout=self.config.timeout_s) as resp:
                    return json.loads(resp.read().decode("utf-8")), attempt
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")[:2000] if exc.fp else ""
                if exc.code < 500 and exc.code not in RETRY_STATUSES:
                    raise _HTTPStatus(exc.code, detail) from exc
                error = f"HTTP {exc.code}: {detail}"
                wait = max(wait, retry_after(exc.headers))
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                error = f"network error: {exc}"
            except json.JSONDecodeError as exc:
                raise ClientError(f"response is not JSON: {exc}") from exc
            if attempt > self.config.max_retries:
                raise ClientError(f"giving up after {attempt} attempts; last error: {error}")
            self._sleep(wait)


# Client errors that a later attempt can fix: request timeout and rate limit.
RETRY_STATUSES = (408, 429)
MAX_RETRY_AFTER_S = 120.0


def retry_after(headers: Any) -> float:
    """Seconds from a Retry-After header in seconds, capped at MAX_RETRY_AFTER_S;
    0 if the header is missing or is an HTTP date."""
    try:
        value = float(headers.get("Retry-After")) if headers is not None else 0.0
    except (TypeError, ValueError):
        return 0.0
    return min(max(value, 0.0), MAX_RETRY_AFTER_S)


class _HTTPStatus(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status
        self.detail = detail


CONTEXT_ERROR_MARKERS = ("exceed_context_size", "exceeds the available context",
                         "context size", "context length", "context window",
                         "maximum context", "n_ctx")


def exceeds_context(detail: str) -> bool:
    """True if an HTTP 4xx error body says the request does not fit the context."""
    text = detail.lower()
    return any(m in text for m in CONTEXT_ERROR_MARKERS)


def _context_error(exc: _HTTPStatus) -> ContextExceededError:
    return ContextExceededError(
        f"the server rejected the request because it exceeds the model context "
        f"(HTTP {exc.status}: {exc.detail})")


def rejects_response_format(detail: str) -> bool:
    """True if an HTTP 400 error body names response_format or json_schema."""
    text = detail.lower()
    return "response_format" in text or "json_schema" in text


class FakeClient:
    """Preset responses keyed by case ID; no network.

    A value is a string (the raw model text), any other JSON value (sent as its
    JSON text), or a list of those, returned one per call in order; the last
    one repeats. A case with no entry gets {"findings": []}.
    """

    def __init__(self, responses: dict[str, Any]):
        self.responses = responses
        self.calls: list[dict] = []
        self._count: dict[str, int] = {}

    @classmethod
    def from_file(cls, path: str | Path) -> FakeClient:
        try:
            data = json.loads(Path(path).read_text("utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"cannot read fake responses {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"{path}: fake responses must be an object keyed by case ID")
        return cls({k: v for k, v in data.items() if not k.startswith("_")})

    def complete(self, messages: list[dict], *, case_id: str | None = None,
                 **params: Any) -> Completion:
        self.calls.append({"case_id": case_id, "messages": messages, "params": params})
        n = self._count.get(case_id, 0)
        self._count[case_id] = n + 1
        value = self.responses.get(case_id, FAKE_DEFAULT)
        if isinstance(value, list):
            value = value[min(n, len(value) - 1)] if value else FAKE_DEFAULT
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        prompt_chars = sum(len(m.get("content") or "") for m in messages)
        usage = {"prompt_tokens": round(prompt_chars / 3.5),
                 "completion_tokens": round(len(text) / 3.5), "estimated": True}
        body = {"object": "chat.completion", "model": params.get("model", "fake"),
                "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                             "finish_reason": "stop"}],
                "usage": usage}
        return Completion(content=text, raw=body, usage=usage)


def make_client(config: ModelConfig) -> ModelClient:
    if config.backend == "fake":
        return FakeClient.from_file(config.responses_file)
    return OpenAIClient(config)
