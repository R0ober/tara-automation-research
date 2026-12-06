"""Write a rule-based review as a run directory (review/run_record.py).

The run directory has the same layout as an LLM reviewer run, so
tara_verification.evaluation scores both reviewers the same way. Each case
gets config, status, findings and evidence; there are no requests or
responses, because the reviewer calls no model.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from ... import __version__
from ...contract import Finding, to_dict
from ..evidence import Documents, resolve_finding
from ..layout import ITEM_FILE, SPEC_FILE, TARA_FILE, case_dir, context_dir
from ..run_record import code_state, utc_now, write_json
from .case import Case

REVIEWER = "rules"
RUN_ENTRIES = {"config.json", "summary.json", "cases"}
CASE_ENTRIES = {"findings.json", "evidence.json", "status.json"}


class RunError(Exception):
    """The run directory cannot be used."""


def prepare_run_dir(run_dir: Path, overwrite: bool) -> None:
    """Make run_dir ready for a new run. An existing non-empty directory is
    replaced only with overwrite=True, and only if it is a rule-reviewer run
    that holds nothing else, so the reviewer never deletes files it did not
    write."""
    if run_dir.is_symlink() or (run_dir.exists() and not run_dir.is_dir()):
        raise RunError(f"{run_dir} exists and is not a directory")
    if run_dir.exists() and any(run_dir.iterdir()):
        if not overwrite:
            raise RunError(f"{run_dir} is not empty; pass --overwrite to replace it")
        foreign = foreign_entries(run_dir)
        if foreign:
            raise RunError(f"{run_dir} holds files the reviewer did not write: {foreign}; "
                           f"refusing to delete them")
        try:
            reviewer = json.loads((run_dir / "config.json").read_text("utf-8")).get("reviewer")
        except (OSError, ValueError, AttributeError):
            reviewer = None
        if reviewer != REVIEWER:
            raise RunError(f"{run_dir} is not a rule-reviewer run; refusing to delete it")
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)


def foreign_entries(run_dir: Path) -> list[str]:
    """Paths in run_dir that a rule-reviewer run does not write, or symlinks."""
    out = []
    for p in sorted(run_dir.iterdir()):
        if p.name not in RUN_ENTRIES or p.is_symlink():
            out.append(p.name)
        elif p.name == "cases":
            if not p.is_dir():
                out.append(p.name)
                continue
            for d in sorted(p.iterdir()):
                if d.is_symlink() or not d.is_dir():
                    out.append(f"cases/{d.name}")
                    continue
                out += [f"cases/{d.name}/{f.name}" for f in sorted(d.iterdir())
                        if f.name not in CASE_ENTRIES or f.is_symlink() or not f.is_file()]
        elif not p.is_file():
            out.append(p.name)
    return out


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def input_hashes(split: Path, cases: list[Case], tara_file: Path | None) -> dict[str, str]:
    """SHA-256 of every input file, keyed by its path relative to the split.
    A clean-baseline TARA is keyed tara_file:<name>, as in an LLM run."""
    hashes: dict[str, str] = {}
    dirs = {context_dir(split, None if tara_file else c.case_id) for c in cases}
    for d in sorted(dirs):
        rel = d.relative_to(split).as_posix()
        for name in (ITEM_FILE, SPEC_FILE):
            hashes[f"{rel}/{name}"] = _sha256(d / name)
    if tara_file is not None:
        hashes[f"tara_file:{tara_file.name}"] = _sha256(tara_file)
    else:
        for c in cases:
            hashes[f"cases/{c.case_id}/{TARA_FILE}"] = _sha256(
                case_dir(split, c.case_id) / TARA_FILE)
    return hashes


def documents(case: Case) -> Documents:
    """The case documents for evidence lookup."""
    return Documents(json.dumps(case.tara, ensure_ascii=False),
                     json.dumps(case.item, ensure_ascii=False), case.spec_text,
                     case.tara, case.item)


def case_status(case_id: str, findings: list[Finding]) -> dict:
    """A status in the fields evaluation reads; zero model calls and tokens."""
    return {"case_id": case_id, "status": "ok", "error": None, "retried": False,
            "model_calls": 0,
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "estimated": False},
            "latency_s": 0.0, "response_format_fallback": False,
            "suspected_truncation": False, "truncation_reasons": [],
            "n_findings": len(findings), "n_dropped": 0}


def write_run(run_dir: Path, split: Path, results: list[tuple[Case, list[Finding]]],
              tara_file: Path | None = None, started_at: str | None = None) -> dict:
    """Write config.json, one record per case and summary.json. Return the
    summary. run_dir must already be prepared. started_at is the time the
    review started (default: now)."""
    cases = [c for c, _ in results]
    config = {
        "run_id": run_dir.name,
        "reviewer": REVIEWER,
        "package_version": __version__,
        "dataset": {"split_dir": str(split), "split": Path(split).name,
                    "tara_file": str(tara_file) if tara_file else None},
        "input_hashes": input_hashes(Path(split), cases, tara_file),
        "cases": [c.case_id for c in cases],
        "code": code_state(),
        "started_at": started_at or utc_now(),
    }
    write_json(run_dir / "config.json", config)
    for case, findings in results:
        d = run_dir / "cases" / case.case_id
        dicts = [to_dict(f) for f in findings]
        write_json(d / "findings.json", {"case_id": case.case_id, "findings": dicts})
        docs = documents(case)
        write_json(d / "evidence.json", {
            "case_id": case.case_id,
            "findings": [resolve_finding(f, docs) for f in findings]})
        write_json(d / "status.json", case_status(case.case_id, findings))
    config["finished_at"] = utc_now()
    write_json(run_dir / "config.json", config)
    summary = {"run_id": run_dir.name, "reviewer": REVIEWER, "cases": len(cases),
               "status_counts": {"ok": len(cases), "invalid_output": 0, "error": 0},
               "findings": sum(len(f) for _, f in results)}
    write_json(run_dir / "summary.json", summary)
    return summary
