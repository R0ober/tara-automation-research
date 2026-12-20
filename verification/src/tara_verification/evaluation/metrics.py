"""Metrics of a reviewer run against labels.

Clean cases (case_type "clean", the unchanged baseline of a system) are part
of the run. Their findings count in the main metrics like any case, give the
clean-case section, and give the baseline findings of the differential view
for every case of the same base. A separate clean-baseline run (--clean-run)
is the older way for a split of one system; it is still accepted, but not
together with clean cases."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..contract import Base, Label, check_label
from .issues import BaselineIssues, issues_for
from .match import CaseMatch, finding_key, match_case

Z95 = 1.959963984540054
DEFECT_GROUPS = ("category", "tier", "origin", "operator", "scenario_id", "case_type")
# Groups that also get precision; by case_type, a false positive on a clean or
# benign case shows under its case type.
FINDING_GROUPS = ("category", "scenario_id", "case_type")


class EvaluationError(Exception):
    """The run or the labels cannot be evaluated."""


def wilson(k: int, n: int, z: float = Z95) -> list[float] | None:
    """Wilson score interval for k successes in n trials; None if n is 0."""
    if n == 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def ratio(k: int, n: int) -> float | None:
    return round(k / n, 4) if n else None


def prf(tp: int, fp: int, fn: int) -> dict:
    p, r = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = round(2 * p * r / (p + r), 4) if p is not None and r is not None and p + r else None
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "precision_ci95": wilson(tp, tp + fp),
            "recall": r, "recall_ci95": wilson(tp, tp + fn), "f1": f1}


# ---------------------------------------------------------------- loading

def read_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvaluationError(f"cannot read {path}: {exc}") from exc


def load_run(run_dir: Path, *, annotator: bool = False) -> dict:
    """Config and per-case status, findings and evidence of a reviewer run.

    A cross-check annotator run is refused unless annotator is true: the
    annotators are never reviewers under evaluation."""
    config = read_json(run_dir / "config.json")
    if (config.get("reviewer") == "annotator") != annotator:
        raise EvaluationError(f"{run_dir}: reviewer {config.get('reviewer')!r} is "
                              + ("not an annotator run" if annotator
                                 else "a cross-check annotator, not a reviewer"))
    cases = {}
    for cid in config["cases"]:
        d = run_dir / "cases" / cid
        if not (d / "status.json").is_file():
            raise EvaluationError(f"{run_dir}: case {cid} has no status.json; resume the run")
        cases[cid] = {"status": read_json(d / "status.json"),
                      "findings": read_json(d / "findings.json")["findings"],
                      "evidence": read_json(d / "evidence.json")["findings"]}
    return {"dir": str(run_dir), "config": config, "cases": cases}


def load_labels(labels_dir: Path, case_ids: list[str]) -> dict[str, Label]:
    labels = {}
    for cid in case_ids:
        label = Label.from_dict(read_json(labels_dir / f"{cid}.json"))
        problems = check_label(label)
        if problems:
            raise EvaluationError(f"label {cid}: {problems}")
        labels[cid] = label
    return labels


def common_base(labels_dir: Path) -> tuple[Base, str]:
    """The single base and split shared by all labels of a dataset."""
    bases = set()
    for p in sorted(Path(labels_dir).glob("*.json")):
        d = read_json(p)
        bases.add((json.dumps(d["base"], sort_keys=True), d["split"]))
    if len(bases) != 1:
        raise EvaluationError(f"{labels_dir}: expected one common base, found {len(bases)}")
    base, split = bases.pop()
    return Base.from_dict(json.loads(base)), split


# ---------------------------------------------------------------- evaluation

def evaluate_run(run: dict, labels: dict[str, Label],
                 table: dict[str, dict]) -> tuple[list[CaseMatch], dict]:
    matches = []
    warnings = []
    for cid, case in run["cases"].items():
        label = labels[cid]
        issues = issues_for(label.base.tara_sha256, table)
        if issues is None:
            warnings.append(f"{cid}: no known-issue table for baseline "
                            f"{label.base.tara_sha256[:12]}")
        matches.append(match_case(label, case["findings"], issues))
    return matches, {"warnings": warnings}


def case_rows(run: dict, labels: dict[str, Label], matches: list[CaseMatch]) -> list[dict]:
    rows = []
    for m in matches:
        case = run["cases"][m.case_id]
        st = case["status"]
        defects = labels[m.case_id].defects
        rows.append({
            "case_id": m.case_id, "case_type": m.case_type, "status": st["status"],
            "defects": [{"defect_id": d.defect_id, "operator": d.operator,
                         "category": d.category, "tier": d.tier, "origin": d.origin,
                         "scenario_id": d.location.scenario_id,
                         "object_id": d.location.object_id, "field": d.location.field,
                         "detected": m.detected[d.defect_id] is not None,
                         "detected_location_only":
                             m.detected_location_only[d.defect_id] is not None}
                        for d in defects],
            "findings": len(m.findings), "tp": m.tp, "fp": m.fp, "fn": m.fn,
            "duplicate": m.count("duplicate"), "known_issue": m.count("known_issue"),
            "invalid_output": int(st["status"] == "invalid_output"),
            "error": int(st["status"] == "error"),
            "dropped_findings": st.get("n_dropped", 0),
            "suspected_truncation": bool(st.get("suspected_truncation")),
        })
    return rows


def finding_rows(run: dict, matches: list[CaseMatch]) -> list[dict]:
    rows = []
    for m in matches:
        evidence = run["cases"][m.case_id]["evidence"]
        for r in m.findings:
            ev = evidence[r.index] if r.index < len(evidence) else None
            rows.append({
                "case_id": m.case_id, "index": r.index, "outcome": r.outcome,
                "defect_id": r.defect_id, "known_issue": r.known_issue,
                "non_defect": r.non_defect, "location_only_defect": r.location_only_defect,
                "category": r.finding["category"], "location": r.finding["location"],
                "claim": r.finding["claim"],
                "evidence_resolved": [e["resolved"] for e in ev["evidence"]] if ev else None,
                "evidence_reasons": [e["reason"] for e in ev["evidence"]] if ev else None,
                "evidence_coarser_path": [bool(e.get("coarser_path")) for e in ev["evidence"]]
                if ev else None,
            })
    return rows


def grouped(labels: dict[str, Label], matches: list[CaseMatch]) -> dict:
    out: dict[str, dict] = {}
    for g in DEFECT_GROUPS:
        acc: dict[str, dict] = defaultdict(lambda: {"defects": 0, "tp": 0, "fp": 0})
        for m in matches:
            for d in labels[m.case_id].defects:
                value = (d.location.scenario_id if g == "scenario_id"
                         else labels[m.case_id].case_type if g == "case_type"
                         else getattr(d, g))
                acc[value]["defects"] += 1
                acc[value]["tp"] += int(m.detected[d.defect_id] is not None)
            if g in FINDING_GROUPS:
                for r in m.findings:
                    if r.outcome == "fp":
                        value = (r.finding["category"] if g == "category"
                                 else labels[m.case_id].case_type if g == "case_type"
                                 else r.finding["location"]["scenario_id"])
                        acc[value]["fp"] += 1
        table = {}
        for value, a in sorted(acc.items()):
            fn = a["defects"] - a["tp"]
            row = {"defects": a["defects"], "tp": a["tp"], "fn": fn,
                   "recall": ratio(a["tp"], a["defects"]),
                   "recall_ci95": wilson(a["tp"], a["defects"])}
            if g in FINDING_GROUPS:
                row.update(fp=a["fp"], precision=ratio(a["tp"], a["tp"] + a["fp"]),
                           precision_ci95=wilson(a["tp"], a["tp"] + a["fp"]))
            table[value] = row
        out[g] = table
    return out


def evidence_stats(findings: list[dict]) -> dict:
    n = len(findings)
    none_ok = sum(1 for f in findings if f["evidence_resolved"] and not any(f["evidence_resolved"]))
    some_bad = sum(1 for f in findings if f["evidence_resolved"] and not all(f["evidence_resolved"]))
    coarse = sum(sum(f.get("evidence_coarser_path") or []) for f in findings)
    return {"findings": n,
            "evidence_resolved_on_coarser_path": coarse,
            "all_evidence_unresolved": none_ok, "all_evidence_unresolved_rate": ratio(none_ok, n),
            "any_evidence_unresolved": some_bad, "any_evidence_unresolved_rate": ratio(some_bad, n)}


def run_stats(run: dict) -> dict:
    statuses = [c["status"] for c in run["cases"].values()]
    n = len(statuses)
    counts = {s: sum(1 for x in statuses if x["status"] == s)
              for s in ("ok", "invalid_output", "error")}
    called = [x for x in statuses if x.get("model_calls")]
    usage = {"prompt_tokens": sum(x["usage"]["prompt_tokens"] for x in statuses),
             "completion_tokens": sum(x["usage"]["completion_tokens"] for x in statuses),
             "estimated": any(x["usage"].get("estimated") for x in statuses)}
    return {"cases": n, "status_counts": counts,
            "invalid_output_rate": ratio(counts["invalid_output"], n),
            "retried_cases": sum(1 for x in statuses if x.get("retried")),
            "model_calls": sum(x.get("model_calls", 0) for x in statuses),
            "dropped_findings": sum(x.get("n_dropped", 0) for x in statuses),
            "response_format_fallback_cases":
                sum(1 for x in statuses if x.get("response_format_fallback")),
            "usage": usage,
            "suspected_truncation": [
                {"case_id": cid, "status": c["status"]["status"],
                 "reasons": c["status"].get("truncation_reasons", [])}
                for cid, c in run["cases"].items() if c["status"].get("suspected_truncation")],
            "context_exceeded": [
                {"case_id": cid, "error": c["status"]["error"]}
                for cid, c in run["cases"].items()
                if (c["status"].get("error") or "").startswith("ContextExceededError")],
            "mean_latency_s": round(sum(x["latency_s"] for x in called) / len(called), 3)
            if called else None}


def view_metrics(run: dict, labels: dict[str, Label], table: dict[str, dict],
                 main: list[CaseMatch], *, field_level: bool = False,
                 persistent: dict[str, set] | None = None) -> dict:
    """An alternative matching view (see match.py): totals, recall by operator,
    and the main-view true positives that are not true positives here.
    persistent maps a base TARA hash to the finding keys of its baseline. A
    case whose base is not in persistent is left out of the view, so the view
    never mixes cases with and without baseline findings."""
    keep = [i for i, cid in enumerate(run["cases"])
            if persistent is None or labels[cid].base.tara_sha256 in persistent]
    ids = list(run["cases"])
    main = [main[i] for i in keep]
    matches = [match_case(labels[ids[i]], run["cases"][ids[i]]["findings"],
                          issues_for(labels[ids[i]].base.tara_sha256, table),
                          field_level=field_level,
                          persistent=(None if persistent is None else
                                      persistent[labels[ids[i]].base.tara_sha256]))
               for i in keep]
    tp, fp, fn = (sum(getattr(m, k) for m in matches) for k in ("tp", "fp", "fn"))
    by_op: dict[str, dict] = defaultdict(lambda: {"defects": 0, "tp": 0})
    for m in matches:
        for d in labels[m.case_id].defects:
            by_op[d.operator]["defects"] += 1
            by_op[d.operator]["tp"] += int(m.detected[d.defect_id] is not None)
    demoted = []
    for m_main, m in zip(main, matches):
        for r_main, r in zip(m_main.findings, m.findings):
            if r_main.outcome == "tp" and r.outcome != "tp":
                f = r.finding
                demoted.append({"case_id": m.case_id, "index": r.index, "outcome": r.outcome,
                                "category": f["category"], "location": f["location"],
                                "claim": f["claim"]})
    return {**prf(tp, fp, fn),
            "cases": len(matches), "cases_left_out": len(ids) - len(matches),
            "duplicate": sum(m.count("duplicate") for m in matches),
            "known_issue": sum(m.count("known_issue") for m in matches),
            "baseline_persistent": sum(m.count("baseline_persistent") for m in matches),
            "by_operator": {op: {**v, "recall": ratio(v["tp"], v["defects"]),
                                 "recall_ci95": wilson(v["tp"], v["defects"])}
                            for op, v in sorted(by_op.items())},
            "main_tp_not_tp_here": demoted}


def clean_finding_keys(clean_run_dir: Path) -> set[tuple[str, str, str, str]]:
    run = load_run(clean_run_dir)
    return {finding_key(f) for c in run["cases"].values() for f in c["findings"]}


def clean_case_keys(run: dict, labels: dict[str, Label]) -> dict[str, set]:
    """Base TARA hash -> finding keys of the clean cases of that base."""
    out: dict[str, set] = {}
    for cid, case in run["cases"].items():
        if labels[cid].case_type == "clean":
            out.setdefault(labels[cid].base.tara_sha256, set()).update(
                finding_key(f) for f in case["findings"])
    return out


def clean_label_bases(labels_dir: Path) -> set[str]:
    """Base TARA hashes that have a clean label in labels_dir."""
    return {d["base"]["tara_sha256"] for p in sorted(Path(labels_dir).glob("*.json"))
            if (d := read_json(p)).get("case_type") == "clean"}


def clean_case_rows(run: dict, labels: dict[str, Label], table: dict[str, dict],
                    matches: list[CaseMatch], findings: list[dict]) -> list[dict]:
    """One row per clean case: its false positives and known issues, and
    whether the reviewed TARA is the canonical baseline of its base."""
    rows = []
    for m in matches:
        label = labels[m.case_id]
        if label.case_type != "clean":
            continue
        entry = table.get(label.base.tara_sha256)
        reviewed = run["config"].get("input_hashes", {}).get(f"cases/{m.case_id}/tara.json")
        own = [f for f in findings if f["case_id"] == m.case_id]
        rows.append({
            "case_id": m.case_id, "system": label.base.system,
            "baseline_tara_sha256": label.base.tara_sha256,
            "canonical_sha256_expected": entry["canonical_sha256"] if entry else None,
            "canonical_sha256_reviewed": reviewed,
            "baseline_verified": bool(entry) and reviewed == entry["canonical_sha256"],
            "status": run["cases"][m.case_id]["status"]["status"],
            "fp": m.fp, "known_issue": m.count("known_issue"),
            "fp_non_defect": sum(1 for f in own if f["outcome"] == "fp" and f["non_defect"]),
            "findings": own,
        })
    return rows


def evaluate(labels_dir: Path, run_dir: Path, clean_run_dir: Path | None,
             table: dict[str, dict]) -> dict:
    run = load_run(run_dir)
    if run["config"]["dataset"].get("tara_file"):
        raise EvaluationError(f"{run_dir} is a clean-baseline run; pass it as --clean-run")
    labels = load_labels(labels_dir, list(run["cases"]))
    in_run_clean = clean_case_keys(run, labels)
    if in_run_clean and clean_run_dir is not None:
        raise EvaluationError(f"{run_dir} has clean cases; do not pass --clean-run as well")
    matches, info = evaluate_run(run, labels, table)
    bases = {lb.base.tara_sha256 for lb in labels.values()}
    if in_run_clean:
        missing = sorted(b[:12] for b in bases - set(in_run_clean))
        if missing:
            info["warnings"].append(f"no clean case in the run for baseline(s) {missing}; "
                                    f"the differential view leaves their cases out")
    elif clean_run_dir is None:
        skipped = sorted(b[:12] for b in bases & clean_label_bases(labels_dir))
        if skipped:
            info["warnings"].append(f"the labels have a clean case for baseline(s) {skipped}, "
                                    f"but the run left it out; there is no differential view "
                                    f"and no clean-case section")
    for cid, case in run["cases"].items():
        st = case["status"]
        if labels[cid].case_type == "clean" and (st["status"] != "ok"
                                                 or st.get("suspected_truncation")):
            info["warnings"].append(f"clean case {cid} has status {st['status']}"
                                    + (" and a suspected truncation"
                                       if st.get("suspected_truncation") else "")
                                    + "; its baseline findings may be incomplete")
    findings = finding_rows(run, matches)
    tp = sum(m.tp for m in matches)
    fp = sum(m.fp for m in matches)
    fn = sum(m.fn for m in matches)
    if in_run_clean:
        differential = view_metrics(run, labels, table, matches, persistent=in_run_clean)
    elif clean_run_dir is not None:
        keys = clean_finding_keys(clean_run_dir)
        differential = view_metrics(run, labels, table, matches, persistent={
            lb.base.tara_sha256: keys for lb in labels.values()})
    else:
        differential = None
    loc = [m.location_only for m in matches]
    loc_tp, loc_fn, loc_fp = (sum(x[k] for x in loc) for k in ("tp", "fn", "fp"))
    cfg = run["config"]
    model = cfg.get("model_config") or {}  # absent in a rule-reviewer run
    metrics = {
        "run": {"dir": str(run_dir), "run_id": cfg["run_id"],
                "reviewer": cfg.get("reviewer"),
                "model": model.get("model"),
                "backend": model.get("backend"),
                "prompt_sha256": (cfg.get("prompt") or {}).get("sha256"),
                "split": cfg["dataset"]["split"],
                "temperature": model.get("temperature"),
                "runtime": cfg.get("runtime")},
        "labels_dir": str(labels_dir),
        "totals": {**prf(tp, fp, fn),
                   "precision_without_clean_cases": ratio(
                       tp, tp + sum(m.fp for m in matches if m.case_type != "clean")),
                   "defects": tp + fn, "findings": len(findings),
                   "duplicate": sum(m.count("duplicate") for m in matches),
                   "known_issue": sum(m.count("known_issue") for m in matches),
                   "fp_non_defect": sum(1 for f in findings
                                        if f["outcome"] == "fp" and f["non_defect"])},
        "location_only": prf(loc_tp, loc_fp, loc_fn),
        "groups": grouped(labels, matches),
        "evidence": evidence_stats(findings),
        "reviewer": run_stats(run),
        "cases": case_rows(run, labels, matches),
        "findings": findings,
        "warnings": info["warnings"],
        "views": {
            "field_level": view_metrics(run, labels, table, matches, field_level=True),
            "differential": differential,
        },
        "clean_cases": clean_case_rows(run, labels, table, matches, findings),
    }
    if clean_run_dir is not None:
        metrics["clean"] = evaluate_clean(labels_dir, clean_run_dir, table)
    return metrics


def evaluate_clean(labels_dir: Path, clean_run_dir: Path, table: dict[str, dict]) -> dict:
    """Treat each case of a clean-baseline run as a label without defects."""
    run = load_run(clean_run_dir)
    if not run["config"]["dataset"].get("tara_file"):
        raise EvaluationError(f"{clean_run_dir} is not a clean-baseline run (no --tara-file)")
    base, split = common_base(labels_dir)
    entry = table.get(base.tara_sha256)
    issues = BaselineIssues.from_entry(base.tara_sha256, entry) if entry else None
    tara_hashes = [v for k, v in run["config"]["input_hashes"].items()
                   if k.startswith("tara_file:")]
    labels = {cid: Label(cid, base, split, "clean", 0, ()) for cid in run["cases"]}
    matches = [match_case(labels[cid], c["findings"], issues)
               for cid, c in run["cases"].items()]
    findings = finding_rows(run, matches)
    return {
        "run": {"dir": str(clean_run_dir), "run_id": run["config"]["run_id"],
                "tara_file": run["config"]["dataset"]["tara_file"]},
        "baseline_tara_sha256": base.tara_sha256,
        "canonical_sha256_expected": entry["canonical_sha256"] if entry else None,
        "canonical_sha256_reviewed": tara_hashes,
        "baseline_verified": bool(entry) and tara_hashes == [entry["canonical_sha256"]],
        "fp": sum(m.fp for m in matches),
        "known_issue": sum(m.count("known_issue") for m in matches),
        "fp_non_defect": sum(1 for f in findings if f["outcome"] == "fp" and f["non_defect"]),
        "evidence": evidence_stats(findings),
        "reviewer": run_stats(run),
        "findings": findings,
    }
