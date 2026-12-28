"""Reviewer A of step 10 with a config that has extra request parameters.

    python run_a.py --split-dir SPLIT --config CONFIG --run-dir RUN \
        [--base-url URL] [--runtime-info FILE]

The command line of reviewer A refuses "request_extra" (the thinking switch and
its budget) and is frozen. This script loads the config with request_config.py,
adds the extra parameters to every call, and leaves the rest to run_review:
prompt v1, documents, schema, retry and records are those of T2. Only a dev split
outside holdout is accepted. Never reads labels.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    import tara_verification  # noqa: F401  (on Minerva: PYTHONPATH=input/src)
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from tara_verification.review.llm.client import ConfigError, make_client  # noqa: E402
from tara_verification.review.llm.request_config import load_request_config  # noqa: E402
from tara_verification.review.llm.reviewer_a import (  # noqa: E402
    ReviewerError, load_runtime_info, load_split, run_review)


class ExtraClient:
    """A client that sends the extra parameters with every request."""

    def __init__(self, client, extra: dict):
        self.client, self.extra = client, extra

    def complete(self, messages, *, case_id=None, **params):
        return self.client.complete(messages, case_id=case_id, **params, **self.extra)


def check_dev(split: Path) -> None:
    parts = {p.lower() for p in (*Path(split).parts, *Path(split).resolve().parts)}
    if parts & {"test", "holdout"} or Path(split).resolve().name != "dev":
        raise ReviewerError(f"{split}: the ablation reads only the dev split of v1 or tune")


def review(split: Path, config_path: Path, run_dir: Path, *, base_url: str | None = None,
           runtime_info: Path | None = None, client=None, log=None) -> dict:
    check_dev(split)
    config, raw, extra = load_request_config(config_path, base_url=base_url)
    if client is None and config.backend == "openai" and not config.base_url:
        raise ConfigError("--base-url is missing")
    return run_review(
        inputs=load_split(split), config=config, config_raw=raw, config_path=config_path,
        client=ExtraClient(client or make_client(config), extra), run_dir=run_dir,
        runtime=load_runtime_info(runtime_info) if runtime_info else None,
        prompt_version="v1", log=log)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--split-dir", required=True, type=Path)
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--run-dir", required=True, type=Path)
    p.add_argument("--base-url")
    p.add_argument("--runtime-info", type=Path)
    a = p.parse_args(argv)

    def log(message: str) -> None:
        print(message, file=sys.stderr, flush=True)

    try:
        s = review(a.split_dir, a.config, a.run_dir, base_url=a.base_url,
                   runtime_info=a.runtime_info, log=log)
    except (ConfigError, ReviewerError) as exc:
        log(f"error: {exc}")
        return 2
    log(f"{s['cases']} cases, {s['status_counts']}")
    return 1 if s["status_counts"]["error"] else 0


if __name__ == "__main__":
    sys.exit(main())
