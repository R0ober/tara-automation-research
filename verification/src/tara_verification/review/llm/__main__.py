"""Command line: python -m tara_verification.review.llm --split-dir ... --config ..."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .client import ConfigError, load_config, make_client
from .reviewer_a import (DEFAULT_PROMPT_VERSION, PROMPT_VERSIONS, ReviewerError,
                         default_run_id, load_runtime_info, load_split, run_review)

DEFAULT_RUNS = Path(__file__).resolve().parents[4] / "runs"
BASE_URL_ENV = "TARA_LLM_BASE_URL"


def _csv(text: str) -> list[str]:
    return [x.strip() for x in text.split(",") if x.strip()]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.review.llm",
        description="LLM reviewer A: one model request per case. Reads only the split "
                    "directory (context/ and cases/); never labels or manifests.")
    p.add_argument("--split-dir", required=True, type=Path,
                   help="split directory, for example verification/datasets/v0/dev")
    p.add_argument("--config", required=True, type=Path, help="model config JSON")
    p.add_argument("--run-id", help="run ID (default: <UTC timestamp>-<config hash[:6]>)")
    p.add_argument("--runs-dir", type=Path, default=DEFAULT_RUNS,
                   help=f"parent directory of run records (default: {DEFAULT_RUNS})")
    p.add_argument("--cases", type=_csv, help="comma-separated case IDs (default: all)")
    p.add_argument("--tara-file", type=Path,
                   help="review this TARA instead of cases/ (clean baseline); the case ID "
                        "is the content hash of the file")
    p.add_argument("--resume", action="store_true",
                   help="continue an existing run; cases with status ok are kept")
    p.add_argument("--base-url",
                   help=f"override the config's base_url (default: ${BASE_URL_ENV} if set)")
    p.add_argument("--prompt-version", choices=sorted(PROMPT_VERSIONS),
                   default=DEFAULT_PROMPT_VERSION,
                   help=f"reviewer A system prompt (default: {DEFAULT_PROMPT_VERSION}); the "
                        "version and the prompt's SHA-256 go into config.json")
    p.add_argument("--runtime-info", type=Path,
                   help="JSON file describing the serving environment (model file, revision "
                        "and SHA-256, llama.cpp image, GPU, server arguments); recorded in "
                        "the run's config.json")
    args = p.parse_args(argv)
    overrides = {}
    if args.base_url is not None:
        overrides["base_url"] = {"value": args.base_url, "source": "--base-url"}
    elif os.environ.get(BASE_URL_ENV):
        overrides["base_url"] = {"value": os.environ[BASE_URL_ENV], "source": BASE_URL_ENV}
    try:
        config, raw = load_config(args.config, base_url=overrides.get("base_url", {}).get("value"))
        runtime = load_runtime_info(args.runtime_info) if args.runtime_info else None
        inputs = load_split(args.split_dir, tara_file=args.tara_file, case_ids=args.cases)
        client = make_client(config)
        run_id = args.run_id or default_run_id(args.config.read_bytes())
        run_dir = args.runs_dir / run_id
        summary = run_review(inputs=inputs, config=config, config_raw=raw,
                             config_path=args.config, client=client, run_dir=run_dir,
                             resume=args.resume, overrides=overrides, runtime=runtime,
                             prompt_version=args.prompt_version,
                             log=lambda m: print(m, file=sys.stderr))
    except (ConfigError, ReviewerError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    c = summary["status_counts"]
    print(f"run {run_dir}: {summary['cases']} cases, ok {c['ok']}, invalid_output "
          f"{c['invalid_output']}, error {c['error']}, {summary['findings']} findings",
          file=sys.stderr)
    return 0 if c["error"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
