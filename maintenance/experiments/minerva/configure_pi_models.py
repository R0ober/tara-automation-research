"""Generate a Pi models.json configuration for a Minerva llama.cpp endpoint."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path


def build_models_config(
    endpoint: str,
    model_id: str = "qwen2.5-1.5b-instruct",
    provider: str = "llama-cpp",
    context_window: int = 16384,
    max_tokens: int = 2048,
) -> dict[str, object]:
    """Return a Pi models.json payload targeting an OpenAI-compatible server."""

    base_url = endpoint.rstrip("/")
    if not base_url.endswith("/v1"):
        base_url = f"{base_url}/v1"
    return {
        "providers": {
            provider: {
                "baseUrl": base_url,
                "api": "openai-completions",
                "apiKey": provider,
                "models": [
                    {
                        "id": model_id,
                        "name": model_id,
                        "contextWindow": context_window,
                        "maxTokens": max_tokens,
                        "samplingParams": {
                            "temperature": 0,
                            "parallel_tool_calls": False,
                            "stop": ["\n<tool_call>"],
                        },
                    }
                ],
            }
        }
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, help="Server base URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--model-id", default="qwen2.5-1.5b-instruct")
    parser.add_argument("--provider", default="llama-cpp")
    parser.add_argument("--context-window", type=int, default=16384)
    parser.add_argument("--max-tokens", type=int, default=2048)
    parser.add_argument("--output", type=Path, required=True, help="Destination models.json path")
    args = parser.parse_args(argv)

    config = build_models_config(
        endpoint=args.endpoint,
        model_id=args.model_id,
        provider=args.provider,
        context_window=args.context_window,
        max_tokens=args.max_tokens,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
