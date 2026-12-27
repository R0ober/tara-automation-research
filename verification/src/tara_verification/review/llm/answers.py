"""Answer store: model answers keyed by the hash of their request.

The key is SHA-256 over the SHA-256 of the model config and the canonical JSON
of the full request (messages and all parameters). It holds no case ID, so
equal requests of different cases share one answer. A store belongs to one
run. Failed requests are not stored.

An invalid answer is asked for once more, as in reviewer A. The retry is a
request of its own with its own key, so a finished store holds the whole
exchange and can be replayed without a model.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Callable

from ..run_record import utc_now, write_json
from .client import ClientError, Completion, ModelClient

ATTEMPTS = 2
# (messages, params, key) -> the stored answer {"key", "completion", ...}
Fetch = Callable[[list, dict, str], dict]


class MissingAnswer(Exception):
    """The store has no answer for a request."""


def request_key(config_sha256: str, messages: list[dict], params: dict) -> str:
    body = json.dumps([config_sha256, messages, params], sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class AnswerStore:
    def __init__(self, root: Path):
        self.root = Path(root)

    def path(self, key: str) -> Path:
        return self.root / f"{key}.json"

    def get(self, key: str) -> dict:
        try:
            answer = json.loads(self.path(key).read_text("utf-8"))
        except FileNotFoundError:
            raise MissingAnswer(f"no answer for request {key[:12]}") from None
        except json.JSONDecodeError as exc:  # a job killed while writing
            raise MissingAnswer(f"unreadable answer for request {key[:12]}: {exc}") from exc
        if answer.get("key") != key:
            raise MissingAnswer(f"the file of request {key[:12]} holds another answer")
        return answer

    def put(self, key: str, completion: Completion) -> dict:
        answer = {"key": key, "answered_at": utc_now(), "completion": completion.to_dict()}
        tmp = self.path(key).with_suffix(".tmp")
        write_json(tmp, answer)
        tmp.replace(self.path(key))
        return answer

    def merge(self, other: Path) -> int:
        """Copy the answers of another directory. A different answer to a request
        that is already answered is an error."""
        n = 0
        for f in sorted(Path(other).glob("*.json")):
            new = AnswerStore(other).get(f.stem)
            if self.path(f.stem).exists():
                if self.get(f.stem)["completion"]["raw"] != new["completion"]["raw"]:
                    raise ValueError(f"two different answers for request {f.stem[:12]}")
                continue
            write_json(self.path(f.stem), new)
            n += 1
        return n


def exchange(messages: list[dict], params: dict, config_sha256: str, fetch: Fetch,
             problem: Callable[[str | None], str | None],
             retry_message: Callable[[str], dict]) -> list[dict]:
    """Ask, and ask once more if problem() rejects the answer. Returns the
    attempts: {"key", "messages", "completion", "error"}."""
    attempts = []
    while True:
        key = request_key(config_sha256, messages, params)
        completion = fetch(messages, params, key)["completion"]
        error = problem(completion["content"])
        attempts.append({"key": key, "messages": messages, "completion": completion,
                         "error": error})
        if error is None or len(attempts) == ATTEMPTS:
            return attempts
        messages = [*messages, {"role": "assistant", "content": completion["content"] or ""},
                    retry_message(error)]


def from_store(store: AnswerStore) -> Fetch:
    return lambda messages, params, key: store.get(key)


def from_model(store: AnswerStore, client: ModelClient) -> Fetch:
    """Use the stored answer, else ask the model and store its answer."""
    def fetch(messages: list, params: dict, key: str) -> dict:
        try:
            return store.get(key)
        except MissingAnswer:
            return store.put(key, client.complete(messages, case_id=key, **params))
    return fetch


def shard_of(items: list, shard: str) -> list:
    """Part i of n of a sorted list, for "i/n" with i from 1 to n."""
    try:
        i, n = (int(x) for x in shard.split("/"))
    except ValueError:
        raise ValueError(f"shard must look like 1/3, got {shard!r}") from None
    if not 1 <= i <= n:
        raise ValueError(f"shard {shard!r} is out of range")
    return items[i - 1::n]


__all__ = ["ATTEMPTS", "AnswerStore", "ClientError", "MissingAnswer", "exchange", "from_model",
           "from_store", "request_key", "shard_of"]
