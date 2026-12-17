"""Hybrid reviewer H1: the rule reviewer plus a filtered LLM run.

    H1 = rules + (A v2 -> F1 + F3a -> B -> F2)

The LLM side arrives already through F1 + F3a (post-filter) and, for H1
proper, reviewer B. This module applies F2 to it (once; an LLM run that went
through F2 is refused) and adds the rule findings. An LLM finding is dropped
as a duplicate if a rule finding of the same case has the same
(scenario_id, object_id, category, field). The field is compared after
removing list indices (postfilter.normalize_field). An LLM finding without a
field falls back to (scenario_id, object_id, category). The rule finding is
kept.

Why the field is part of the key: evaluation counts an extra match on a
detected defect as a duplicate, not as a false positive, so removing such a
finding gains nothing. Without the field, an LLM finding of an L-tier defect
would be removed whenever a rule finding of the same category sits on the
same object, for example a C3 score and a C7 rationale on one node of a
triple case.

No model calls. The split is read through reviewer_a.load_split (labels and
dataset roots are refused) to check the TARA hashes and to resolve evidence.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from .. import __version__
from ..contract import Finding
from .evidence import Documents, resolve_finding
from .llm.postfilter import FILTER_VERSION, normalize_field, rule_f2
from .llm.reviewer_a import ReviewerError, check_reviewer_path, load_split
from .run_record import code_state, utc_now, write_json

REVIEWER = "hybrid_h1"
STATUS_ORDER = ("ok", "invalid_output", "error")


class HybridError(Exception):
    pass


def _read(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HybridError(f"cannot read {path}: {exc}") from exc


def _load(run: Path) -> dict:
    run = Path(run)
    try:
        check_reviewer_path(run)
    except ReviewerError as exc:
        raise HybridError(str(exc)) from exc
    config = _read(run / "config.json")
    cases = {}
    for cid in config.get("cases") or []:
        d = run / "cases" / cid
        cases[cid] = {"status": _read(d / "status.json"),
                      "findings": _read(d / "findings.json").get("findings") or []}
    return {"dir": run, "config": config, "cases": cases}


def llm_filters(config: dict) -> list[str]:
    """Post-filters applied anywhere in the LLM run's chain (its own and its
    source run's)."""
    out = []
    for block in (config.get("postfilter"), (config.get("source_run") or {}).get("postfilter")):
        if isinstance(block, dict):
            out += list(block.get("filters") or [])
    return out


def key(finding: dict, with_field: bool = True) -> tuple:
    loc = finding.get("location") or {}
    base = (loc.get("scenario_id"), loc.get("object_id"), finding.get("category"))
    return (*base, normalize_field(loc.get("field"))) if with_field else base


def is_duplicate(finding: dict, rule_findings: list[dict]) -> bool:
    """Same (scenario_id, object_id, category, field) as a rule finding; without a
    field, the same (scenario_id, object_id, category)."""
    if normalize_field((finding.get("location") or {}).get("field")):
        return key(finding) in {key(r) for r in rule_findings}
    return key(finding, False) in {key(r, False) for r in rule_findings}


def _worse(a: str, b: str) -> str:
    return max(a, b, key=lambda s: STATUS_ORDER.index(s) if s in STATUS_ORDER else 2)


def run_hybrid(*, rules_run: Path, llm_run: Path, split_dir: Path, run_id: str,
               runs_dir: Path) -> dict:
    rules, llm = _load(rules_run), _load(llm_run)
    if rules["config"].get("reviewer") != "rules":
        raise HybridError(f"{rules_run} is not a rule reviewer run")
    if llm["config"].get("reviewer") in ("rules", "annotator"):
        raise HybridError(f"{llm_run} is not an LLM reviewer run")
    if "F2" in llm_filters(llm["config"]):
        raise HybridError(f"{llm_run} already went through F2; H1 applies F2 once")
    if sorted(rules["cases"]) != sorted(llm["cases"]):
        raise HybridError("the rule run and the LLM run have different cases")
    try:
        inputs = load_split(split_dir, case_ids=list(rules["config"]["cases"]))
    except ReviewerError as exc:
        raise HybridError(str(exc)) from exc
    for cid in inputs.cases:
        k = f"cases/{cid}/tara.json"
        digests = {inputs.hashes[k], (rules["config"].get("input_hashes") or {}).get(k),
                   (llm["config"].get("input_hashes") or {}).get(k)}
        if len(digests) != 1:
            raise HybridError(f"{cid}: the TARA differs between the split, the rule run and "
                              "the LLM run")
    out = Path(runs_dir) / run_id
    if out.exists():
        raise HybridError(f"{out} exists; a hybrid run needs a new run ID")
    out.mkdir(parents=True)
    sources: dict[str, Any] = {}
    totals = dict.fromkeys(("rules", "llm_in", "llm_f2", "llm_duplicate", "llm_kept"), 0)
    for cid in rules["config"]["cases"]:
        r_case, l_case = rules["cases"][cid], llm["cases"][cid]
        rule_findings = r_case["findings"]
        merged, origin, removed = list(rule_findings), [], []
        origin += [{"source": "rules", "index": i} for i in range(len(rule_findings))]
        tara = json.loads(inputs.cases[cid])
        for i, f in enumerate(l_case["findings"]):
            reason = rule_f2(f, tara)
            if reason:
                removed.append({"index": i, "why": "F2", "reason": reason, "finding": f})
            elif is_duplicate(f, rule_findings):
                removed.append({"index": i, "why": "duplicate",
                                "reason": "a rule finding has the same key", "finding": f})
            else:
                merged.append(f)
                origin.append({"source": "llm", "index": i})
        n_f2 = sum(1 for x in removed if x["why"] == "F2")
        counts = {"rules": len(rule_findings), "llm_in": len(l_case["findings"]),
                  "llm_f2": n_f2, "llm_duplicate": len(removed) - n_f2,
                  "llm_kept": len(merged) - len(rule_findings)}
        for k, v in counts.items():
            totals[k] += v
        ctx = inputs.contexts[cid]
        docs = Documents.from_texts(inputs.cases[cid], ctx.item_text, ctx.spec_text)
        ls, rs = l_case["status"], r_case["status"]
        status = {**ls, "case_id": cid,
                  "status": _worse(rs.get("status", "ok"), ls.get("status", "ok")),
                  "error": ls.get("error") or rs.get("error"),
                  "n_findings": len(merged), "hybrid": counts}
        d = out / "cases" / cid
        write_json(d / "findings.json", {"case_id": cid, "findings": merged, "dropped": [],
                                         "invalid_output": None})
        write_json(d / "evidence.json", {"case_id": cid, "findings": [
            resolve_finding(Finding.from_dict(f), docs) for f in merged]})
        write_json(d / "status.json", status)
        sources[cid] = {"findings": origin, "removed": removed}
    if (Path(llm_run) / "prompt").is_dir():
        shutil.copytree(Path(llm_run) / "prompt", out / "prompt")
    lc = llm["config"]
    record = {
        "run_id": run_id, "reviewer": REVIEWER, "package_version": __version__,
        "rules_run_id": rules["config"].get("run_id"),
        "llm_run_id": lc.get("run_id"),
        "llm_chain": {"reviewer": lc.get("reviewer"), "prompt": lc.get("prompt"),
                      "postfilter": lc.get("postfilter"), "source_run": lc.get("source_run")},
        "prompt": lc.get("prompt"),
        "f2_filter_version": FILTER_VERSION,
        "duplicate_key": ["scenario_id", "object_id", "category", "field"],
        "dataset": {"split_dir": str(split_dir), "split": Path(split_dir).name},
        "input_hashes": inputs.hashes,
        "cases": list(rules["config"]["cases"]),
        "code": code_state(), "created": utc_now(),
    }
    write_json(out / "config.json", record)
    summary = {"run_id": run_id, "cases": len(record["cases"]), **totals,
               "findings": totals["rules"] + totals["llm_kept"]}
    write_json(out / "summary.json", summary)
    write_json(out / "hybrid.json", {"run_id": run_id, "totals": totals, "cases": sources})
    return summary


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.review.hybrid",
        description="Hybrid reviewer H1: rule findings plus the findings of an LLM run "
                    "after F2, without duplicates. No model calls; never reads labels.")
    p.add_argument("--rules-run", required=True, type=Path, help="rule reviewer run")
    p.add_argument("--llm-run", required=True, type=Path,
                   help="LLM run after F1 + F3a (and reviewer B for H1); not through F2")
    p.add_argument("--split-dir", required=True, type=Path, help="the split both runs reviewed")
    p.add_argument("--run-id", required=True)
    p.add_argument("--runs-dir", required=True, type=Path)
    args = p.parse_args(argv)
    try:
        s = run_hybrid(rules_run=args.rules_run, llm_run=args.llm_run,
                       split_dir=args.split_dir, run_id=args.run_id, runs_dir=args.runs_dir)
    except HybridError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"run {args.runs_dir / args.run_id}: {s['rules']} rule findings, LLM "
          f"{s['llm_in']} in, {s['llm_f2']} dropped by F2, {s['llm_duplicate']} duplicates, "
          f"{s['llm_kept']} kept; {s['findings']} findings", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
