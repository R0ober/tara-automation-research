"""Configs with extra request parameters (review/llm/request_config.py)."""

import json
from pathlib import Path

import pytest

from tara_verification.review.llm.client import ConfigError, load_config
from tara_verification.review.llm.request_config import load_request_config

ROOT = Path(__file__).resolve().parents[1]
MODELS = json.loads((ROOT / "experiments/probe/models.json").read_text("utf-8"))
SETTINGS = json.loads((ROOT / "experiments/probe/settings.json").read_text("utf-8"))


def write(tmp_path, **extra):
    path = tmp_path / "c.json"
    path.write_text(json.dumps({"backend": "openai", "model": "m", "context_tokens": 1000,
                                **extra}), "utf-8")
    return path


@pytest.mark.parametrize("name, model", [("minerva-qwen3.6-35b-a3b-d", "qwen3.6-35b-a3b"),
                                         ("minerva-qwen3.8-27b-b", "qwen3.8-27b")])
def test_the_qwen_configs_send_the_request_of_the_probe(name, model):
    config, _, extra = load_request_config(ROOT / "configs" / f"{name}.json")
    assert config.model == MODELS[model]["alias"]
    assert {**config.sampling_params(), **extra} == {
        "model": MODELS[model]["alias"], **SETTINGS["sampling"]["greedy"],
        "seed": SETTINGS["seed"], "max_tokens": SETTINGS["max_tokens"]["on"],
        **SETTINGS["thinking"]["on"]}
    assert config.context_tokens == SETTINGS["context_tokens"]
    assert config.response_format == "json_schema"


def test_the_budget_experiment_changes_the_budget_only():
    base, _, base_extra = load_request_config(ROOT / "configs/minerva-qwen3.6-35b-a3b-d.json")
    big, _, big_extra = load_request_config(
        ROOT / "configs/minerva-qwen3.6-35b-a3b-d-b8192.json")
    assert big_extra == {**base_extra, "reasoning_budget_tokens": 8192}
    assert {**big.to_dict(), "max_tokens": 6144} == base.to_dict()
    assert big.max_tokens - 8192 == base.max_tokens - base_extra["reasoning_budget_tokens"]


def test_the_old_loader_still_refuses_the_new_field(tmp_path):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, base_url="http://x", request_extra={}))


@pytest.mark.parametrize("extra", [
    {"request_extra": {"temperature": 1}}, {"request_extra": {"messages": []}},
    {"request_extra": []}, {"unknown": 1}, {"context_tokens": None},
    {"context_tokens": -1, "base_url": "http://x"}])
def test_bad_configs_are_refused(tmp_path, extra):
    with pytest.raises(ConfigError):
        load_request_config(write(tmp_path, **extra))


def test_base_url_override(tmp_path):
    path = write(tmp_path, request_extra={"cache_prompt": False})
    assert load_request_config(path)[0].base_url is None
    config, raw, extra = load_request_config(path, base_url="http://x/v1")
    assert config.base_url == "http://x/v1" and extra == {"cache_prompt": False}
    assert "base_url" not in raw
