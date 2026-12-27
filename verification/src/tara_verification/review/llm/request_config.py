"""Model configs with extra request parameters.

client.load_config refuses unknown fields and stays as it is. A config for
the decomposed reviewer has one more field, "request_extra": parameters that
are sent with every request, such as the thinking switch and its budget. They
may not replace a parameter that the config or the reviewer sets itself.
"""

from __future__ import annotations

import json
from pathlib import Path

from .client import ConfigError, ModelConfig, _check

EXTRA = "request_extra"
RESERVED = {"model", "messages", "temperature", "top_p", "seed", "max_tokens",
            "response_format", "stream"}


def load_request_config(path: Path, *, base_url: str | None = None
                        ) -> tuple[ModelConfig, dict, dict]:
    """(config, raw JSON, extra request parameters)."""
    try:
        raw = json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read model config {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: the config must be a JSON object")
    extra = raw.get(EXTRA, {})
    if not isinstance(extra, dict):
        raise ConfigError(f"{path}: {EXTRA} must be an object")
    if RESERVED & set(extra):
        raise ConfigError(f"{path}: {EXTRA} must not set {sorted(RESERVED & set(extra))}")
    known = set(ModelConfig.__dataclass_fields__)
    unknown = sorted(set(raw) - known - {"comment", EXTRA})
    if unknown:
        raise ConfigError(f"{path}: unknown config fields {unknown}")
    values = {k: v for k, v in raw.items() if k in known}
    for required in ("backend", "model", "context_tokens"):
        if values.get(required) is None:
            raise ConfigError(f"{path}: missing {required!r}")
    if values.get("responses_file") is not None:
        values["responses_file"] = str((Path(path).parent / values["responses_file"]).resolve())
    if base_url is not None:
        values["base_url"] = base_url
    config = ModelConfig(**values)
    # base_url is only known on the server; planning needs none.
    if config.backend != "openai" or config.base_url:
        _check(config, path)
    return config, raw, extra
