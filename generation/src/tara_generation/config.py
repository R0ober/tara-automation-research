"""Chat model settings.

Every parameter we send to the model server lives in this file, so you can
compare the stages at a glance. The server address and model name come from
environment variables that ``job.sh`` sets on Minerva.
"""

import os
from dataclasses import dataclass
from urllib.parse import urlsplit

from langchain_openai import ChatOpenAI


@dataclass(frozen=True)
class ChatSettings:
    """Sampling and limit settings for one kind of agent."""

    temperature: float
    timeout_s: int
    max_tokens: int


# Asset identification (propose and consolidate): deterministic answers.
ASSET_IDENTIFICATION_CHAT = ChatSettings(temperature=0.1, timeout_s=1440, max_tokens=32768)

# Threat scenarios: slightly more varied answers, and more room for long replies.
THREAT_SCENARIO_CHAT = ChatSettings(temperature=0.1, timeout_s=1440, max_tokens=32768)

# Attack trees: replies can reach 64k tokens (~30 min at ~35 tokens/s), so the
# timeout is doubled. job.sh sizes the server context to fit them.
ATTACK_PATH_CHAT = ChatSettings(temperature=0.1, timeout_s=2880, max_tokens=65536)


def read_model_settings() -> tuple[str, str]:
    """Reads the model server URL and model name from the environment.

    Returns:
        ``(base_url, model_name)`` from ``OPENAI_BASE_URL`` and ``OPENAI_MODEL``.

    Raises:
        ValueError: If a variable is missing or the URL is not HTTP(S).
    """
    base_url = os.environ.get("OPENAI_BASE_URL", "").strip().rstrip("/")
    model = os.environ.get("OPENAI_MODEL", "").strip()
    if not base_url:
        raise ValueError("Set OPENAI_BASE_URL to the model server API URL.")
    url = urlsplit(base_url)
    if url.scheme not in ("http", "https") or not url.hostname:
        raise ValueError("OPENAI_BASE_URL must be an HTTP or HTTPS URL with a host.")
    if not model:
        raise ValueError("Set OPENAI_MODEL to the model name served at OPENAI_BASE_URL.")
    return base_url, model


def create_chat_model(settings: ChatSettings) -> ChatOpenAI:
    """Builds a chat client for the model server configured in the environment."""
    base_url, model_name = read_model_settings()
    return ChatOpenAI(
        model=model_name,
        base_url=base_url,
        # The local llama server ignores the key, but the client requires one.
        api_key=os.environ.get("OPENAI_API_KEY") or "unused",
        temperature=settings.temperature,
        timeout=settings.timeout_s,
        max_tokens=settings.max_tokens,
        # No automatic HTTP retries. A failed pass is recorded and can be rerun.
        max_retries=0,
    )
