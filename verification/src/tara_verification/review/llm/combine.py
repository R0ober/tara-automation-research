"""Combine the runs of the checkers of reviewer D into one run.

    python -m tara_verification.review.llm.combine --run RUN --run RUN ... \
        --overlap infeasible|unsupported|both --run-id ID --runs-dir DIR

Each checker may have its own run, because prompt versions and thinking
budgets differ. All runs must have reviewed the same cases with the same input
files, and no checker may occur twice. The output has the reviewer A format.

Overlap: an "infeasible" and an "unsupported" finding of a case with the same
scenario, object and field (without list indices). --overlap says which one
stays: the infeasible one, the unsupported one, or both. The removed findings
are recorded in combine.json. No model calls, and no labels are read.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from ... import __version__
from ..run_record import code_state, utc_now, write_json
from .postfilter import normalize_field
from .reviewer_a import ReviewerError, check_reviewer_path, sha256_text, token_summary
from .reviewer_d import CHECKERS, REVIEWER

OVERLAPS = ("infeasible", "unsupported", "both")
STATUS_ORDER = ("ok", "invalid_output", "error")


class CombineError(ReviewerError):
    pass


def _read(path: Path):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CombineError(f"cannot read {path}: {exc}") from exc


def place(finding: dict) -> tuple:
    loc = finding["location"]
    return loc["scenario_id"], loc["object_id"], normalize_field(loc["field"])


def overlap_drops(findings: list[dict], overlap: str) -> list[int]:
    """Indices of the findings that the overlap treatment removes."""
    if overlap not in OVERLAPS:
        raise CombineError(f"overlap must be one of {OVERLAPS}, got {overlap!r}")
    if overlap == "both":
        return []
    places = {c: {place(f) for f in findings if f["category"] == c}
              for c in ("infeasible", "unsupported")}
    shared = places["infeasible"] & places["unsupported"]
    loser = "unsupported" if overlap == "infeasible" else "infeasible"
    return [i for i, f in enumerate(findings) if f["category"] == loser and place(f) in shared]


def _merge_status(cid: str, parts: list[dict], n_findings: int) -> dict:
    usage = {k: sum(p["usage"][k] for p in parts) for k in ("prompt_tokens", "completion_tokens")}
    return {
        "case_id": cid,
        "status": max((p["status"] for p in parts), key=STATUS_ORDER.index),
        "error": "; ".join(p["error"] for p in parts if p["error"]) or None,
        "retried": any(p["retried"] for p in parts),
        **{k: sum(p[k] for p in parts) for k in ("model_calls", "units", "cache_hits",
                                                 "estimated_input_tokens")},
        "usage": {**usage, "estimated": any(p["usage"]["estimated"] for p in parts)},
        "latency_s": round(sum(p["latency_s"] for p in parts), 3),
        "response_format_fallback": any(p["response_format_fallback"] for p in parts),
        "calls": [c for p in parts for c in p["calls"]],
        "suspected_truncation": any(p["suspected_truncation"] for p in parts),
        "truncation_reasons": [r for p in parts for r in p["truncation_reasons"]],
        "n_findings": n_findings, "n_dropped": 0}


def combine_runs(*, runs: list[Path], overlap: str, run_id: str, runs_dir: Path) -> dict:
    """Write the combined run and return its summary.json."""
    overlap_drops([], overlap)  # refuses an unknown treatment
    for r in runs:
        check_reviewer_path(r)
    configs = [_read(Path(r) / "config.json") for r in runs]
    if not configs:
        raise CombineError("no run given")
    first = configs[0]
    for r, c in zip(runs, configs):
        if c.get("reviewer") != REVIEWER or "requests" not in c:
            raise CombineError(f"{r} is not a run of a checker of reviewer D")
        for k in ("cases", "input_hashes", "holdout_look"):
            if c.get(k) != first.get(k):
                raise CombineError(f"{r} and {runs[0]} differ in {k}")
    prompts: dict[str, dict] = {}
    for r, c in zip(runs, configs):
        for name, p in c["prompts"].items():
            if name in prompts:
                raise CombineError(f"checker {name} is in two runs")
            prompts[name] = {**p, "run_id": c["run_id"], "run_dir": str(r),
                             "model_config_sha256": c["model_config_sha256"]}
    order = [n for n in CHECKERS if n in prompts]
    runs = sorted(runs, key=lambda r: min(
        order.index(n) for n, p in prompts.items() if p["run_dir"] == str(r)))
    out = Path(runs_dir) / run_id
    if out.exists():
        raise CombineError(f"{out} exists; a combined run needs a new run ID")
    out.mkdir(parents=True)
    (out / "prompt").mkdir()
    for r in runs:
        for f in sorted((Path(r) / "prompt").glob("*.txt")):
            shutil.copy2(f, out / "prompt" / f.name)
    statuses, removed = [], {}
    for cid in first["cases"]:
        dirs = [Path(r) / "cases" / cid for r in runs]
        findings = [f for d in dirs for f in _read(d / "findings.json")["findings"]]
        evidence = [e for d in dirs for e in _read(d / "evidence.json")["findings"]]
        if len(findings) != len(evidence):
            raise CombineError(f"{cid}: findings and evidence differ in length")
        drops = overlap_drops(findings, overlap)
        kept = [i for i in range(len(findings)) if i not in drops]
        if drops:
            removed[cid] = [findings[i] for i in drops]
        status = _merge_status(cid, [_read(d / "status.json") for d in dirs], len(kept))
        statuses.append(status)
        d = out / "cases" / cid
        write_json(d / "status.json", status)
        write_json(d / "findings.json", {"case_id": cid, "findings": [findings[i] for i in kept],
                                         "dropped": [], "invalid_output": status["error"]})
        write_json(d / "evidence.json", {"case_id": cid, "findings": [evidence[i] for i in kept]})
    summaries = [_read(Path(r) / "summary.json") for r in runs]
    n_removed = sum(map(len, removed.values()))
    summary = {
        "run_id": run_id, "reviewer": REVIEWER, "cases": len(statuses), "overlap": overlap,
        "status_counts": {k: sum(s["status"] == k for s in statuses) for k in STATUS_ORDER},
        "findings": sum(s["n_findings"] for s in statuses), "overlap_removed": n_removed,
        "requests": {k: sum(s["requests"][k] for s in summaries) for k in summaries[0]["requests"]},
        "model_calls": sum(s["model_calls"] for s in statuses),
        "latency_s": round(sum(s["latency_s"] for s in statuses), 3),
        "suspected_truncation_cases": [s["case_id"] for s in statuses
                                       if s["suspected_truncation"]],
        "tokens": token_summary(statuses)}
    write_json(out / "config.json", {
        "run_id": run_id, "reviewer": REVIEWER, "package_version": __version__,
        "combined_from": [c["run_id"] for c in configs], "overlap": overlap,
        "prompt": {"path": "prompt/", "version": ",".join(
            f"{n}={prompts[n]['version']}" for n in order),
            "sha256": sha256_text(json.dumps([[n, prompts[n]["version"], prompts[n]["sha256"]]
                                              for n in order]))},
        "prompts": {n: prompts[n] for n in order},
        "dataset": first["dataset"], "holdout_look": first.get("holdout_look"),
        "input_hashes": first["input_hashes"], "cases": first["cases"],
        "code": code_state(), "created": utc_now()})
    write_json(out / "summary.json", summary)
    write_json(out / "combine.json", {"run_id": run_id, "overlap": overlap, "removed": removed})
    return summary


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m tara_verification.review.llm.combine",
                                description="Combine checker runs of reviewer D. No model "
                                            "calls; never reads labels.")
    p.add_argument("--run", required=True, action="append", type=Path)
    p.add_argument("--overlap", required=True, choices=OVERLAPS)
    p.add_argument("--run-id", required=True)
    p.add_argument("--runs-dir", required=True, type=Path)
    a = p.parse_args(argv)
    try:
        s = combine_runs(runs=a.run, overlap=a.overlap, run_id=a.run_id, runs_dir=a.runs_dir)
    except ReviewerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"run {a.runs_dir / a.run_id}: {s['findings']} findings, {s['overlap_removed']} "
          f"removed as overlap", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
