"""Command line of reviewer B:

    python -m tara_verification.review.llm.verify --source-run RUN --split-dir SPLIT \
        --config CONFIG --run-id ID [--runs-dir DIR] [--resume] [--base-url URL] \
        [--runtime-info FILE] [--prompt-version v1|v2]
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .__main__ import BASE_URL_ENV, DEFAULT_RUNS
from .client import ConfigError, load_config, make_client
from .reviewer_a import ReviewerError, load_runtime_info
from .reviewer_b import DEFAULT_PROMPT_VERSION, PROMPT_VERSIONS, run_verify


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.review.llm.verify",
        description="LLM reviewer B: check each finding of a reviewer run, one model "
                    "request per finding, and write a new run directory. Reads only the "
                    "source run and the split directory; never labels or manifests.")
    p.add_argument("--source-run", required=True, type=Path,
                   help="run directory of the reviewer run to check: a reviewer A run "
                        "(it may be post-filtered) or a rule reviewer run")
    p.add_argument("--split-dir", required=True, type=Path,
                   help="the split the source run reviewed, for example "
                        "verification/datasets/v1/dev")
    p.add_argument("--config", required=True, type=Path, help="model config JSON")
    p.add_argument("--run-id", required=True, help="run ID of the B run")
    p.add_argument("--runs-dir", type=Path, default=DEFAULT_RUNS,
                   help=f"parent directory of run records (default: {DEFAULT_RUNS})")
    p.add_argument("--resume", action="store_true",
                   help="continue an existing run; complete cases are kept")
    p.add_argument("--base-url",
                   help=f"override the config's base_url (default: ${BASE_URL_ENV} if set)")
    p.add_argument("--runtime-info", type=Path,
                   help="JSON file describing the serving environment; recorded in "
                        "config.json")
    p.add_argument("--prompt-version", choices=tuple(PROMPT_VERSIONS),
                   default=DEFAULT_PROMPT_VERSION,
                   help=f"reviewer B system prompt (default: {DEFAULT_PROMPT_VERSION})")
    args = p.parse_args(argv)
    overrides = {}
    if args.base_url is not None:
        overrides["base_url"] = {"value": args.base_url, "source": "--base-url"}
    elif os.environ.get(BASE_URL_ENV):
        overrides["base_url"] = {"value": os.environ[BASE_URL_ENV], "source": BASE_URL_ENV}
    run_dir = args.runs_dir / args.run_id
    try:
        config, raw = load_config(args.config, base_url=overrides.get("base_url", {}).get("value"))
        runtime = load_runtime_info(args.runtime_info) if args.runtime_info else None
        summary = run_verify(source=args.source_run, split_dir=args.split_dir, config=config,
                             config_raw=raw, config_path=args.config,
                             client=make_client(config), run_dir=run_dir,
                             resume=args.resume, overrides=overrides, runtime=runtime,
                             prompt_version=args.prompt_version,
                             log=lambda m: print(m, file=sys.stderr))
    except (ConfigError, ReviewerError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    d = summary["decisions"]
    print(f"run {run_dir}: {summary['source_findings']} findings checked, "
          f"{summary['findings']} kept (" + ", ".join(f"{k} {v}" for k, v in d.items())
          + ")", file=sys.stderr)
    return 0 if summary["status_counts"]["error"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
