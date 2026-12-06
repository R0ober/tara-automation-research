"""Helpers shared by the reviewers that write a run directory.

A run directory is the format that tara_verification.evaluation reads:

    <run>/config.json                 run_id, reviewer, dataset, input_hashes, cases, code
    <run>/summary.json
    <run>/cases/<case_id>/status.json   status ("ok", "invalid_output" or "error")
    <run>/cases/<case_id>/findings.json {"case_id", "findings": [...]}
    <run>/cases/<case_id>/evidence.json {"case_id", "findings": [resolution per finding]}

The LLM reviewer also writes the prompt, requests and responses.
"""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", "utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def code_state() -> dict:
    """Commit of the code and whether the verification sources are modified."""
    here = Path(__file__).resolve().parent

    def git(*args: str) -> str | None:
        try:
            r = subprocess.run(["git", "-C", str(here), *args], capture_output=True,
                               text=True, check=False)
        except OSError:
            return None
        return r.stdout.strip() if r.returncode == 0 else None

    status = git("status", "--porcelain", "--", str(here.parents[1]))
    return {"commit": git("rev-parse", "HEAD"),
            "dirty": bool(status) if status is not None else None}
