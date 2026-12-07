"""Render metrics.json as report.md."""

from __future__ import annotations

from typing import Any


def fmt(x: Any) -> str:
    if x is None:
        return "–"
    if isinstance(x, float):
        return f"{x:.3f}"
    if isinstance(x, list) and len(x) == 2 and all(isinstance(v, float) for v in x):
        return f"[{x[0]:.3f}, {x[1]:.3f}]"
    return str(x)


def table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    def cell(v: Any) -> str:
        return fmt(v).replace("|", "\\|").replace("\n", " ")
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(cell(v) for v in r) + " |" for r in rows]
    return out


def loc(location: dict) -> str:
    return f"{location['scenario_id']} / {location['object_id']} / {location['field']}"


def evidence_cell(f: dict) -> str:
    resolved = f["evidence_resolved"]
    if not resolved:
        return "–"
    return f"{sum(resolved)}/{len(resolved)}"


def render(m: dict) -> str:
    t, lo, rv, ev = m["totals"], m["location_only"], m["reviewer"], m["evidence"]
    lines = [f"# Reviewer evaluation: {m['run']['run_id']}", "",
             f"- Run: `{m['run']['dir']}`",
             f"- Reviewer: `{m['run'].get('reviewer')}`"]
    if m["run"]["backend"] is not None:
        lines += [f"- Backend: `{m['run']['backend']}`, model: `{m['run']['model']}`",
                  f"- Prompt SHA-256: `{m['run']['prompt_sha256']}`"]
    lines += [f"- Split: `{m['run']['split']}`; labels: `{m['labels_dir']}`"]
    rt = m["run"].get("runtime")
    if rt:
        gpu = rt["gpu"]
        gpu = gpu.get("name", gpu) if isinstance(gpu, dict) else gpu
        lines += [f"- Model file: `{rt['model']['file']}` from `{rt['model']['repo']}` "
                  f"@ `{rt['model']['revision']}`, SHA-256 `{rt['model']['sha256']}`",
                  f"- llama.cpp image: `{rt['llama_image']['source']}`; GPU: `{gpu}`"]
    lines.append("")
    if rv["usage"]["estimated"]:
        lines += ["Token counts are estimates (characters / 3.5), not server counts.", ""]
    for w in m["warnings"]:
        lines.append(f"- Warning: {w}")

    lines += ["## Summary", ""]
    lines += table(["Metric", "Value"], [
        ["Cases", rv["cases"]],
        ["Status ok / invalid_output / error",
         " / ".join(str(rv["status_counts"][k]) for k in ("ok", "invalid_output", "error"))],
        ["invalid_output rate", rv["invalid_output_rate"]],
        ["Retried cases", rv["retried_cases"]],
        ["Model calls", rv["model_calls"]],
        ["Dropped (invalid) findings", rv["dropped_findings"]],
        ["Injected defects", t["defects"]],
        ["Valid findings", t["findings"]],
        ["TP / FP / FN", f"{t['tp']} / {t['fp']} / {t['fn']}"],
        ["Duplicates (not FP)", t["duplicate"]],
        ["Known issues (not FP)", t["known_issue"]],
        ["FP on known non-defects", t["fp_non_defect"]],
        ["Precision (95% Wilson CI)", f"{fmt(t['precision'])} {fmt(t['precision_ci95'])}"],
        ["Recall (95% Wilson CI)", f"{fmt(t['recall'])} {fmt(t['recall_ci95'])}"],
        ["F1", t["f1"]],
        ["Location-only TP / FP / FN", f"{lo['tp']} / {lo['fp']} / {lo['fn']}"],
        ["Location-only precision / recall", f"{fmt(lo['precision'])} / {fmt(lo['recall'])}"],
        ["Findings with all evidence unresolved",
         f"{ev['all_evidence_unresolved']} ({fmt(ev['all_evidence_unresolved_rate'])})"],
        ["Findings with any evidence unresolved",
         f"{ev['any_evidence_unresolved']} ({fmt(ev['any_evidence_unresolved_rate'])})"],
        ["Evidence items resolved on a coarser path", ev["evidence_resolved_on_coarser_path"]],
        ["Prompt / completion tokens",
         f"{rv['usage']['prompt_tokens']} / {rv['usage']['completion_tokens']}"],
        ["Mean latency per case (s)", rv["mean_latency_s"]],
        ["Cases with response_format fallback", rv["response_format_fallback_cases"]],
        ["Suspected truncation (cases)", len(rv["suspected_truncation"])],
        ["Context exceeded errors (cases)", len(rv["context_exceeded"])],
    ])
    lines += _truncation(rv)
    lines += ["", _independence_note(m)]
    lines += _views(m)

    lines += ["", "## By group", "",
              "Recall counts injected defects by their label attributes. Precision is given "
              "only for groups that a finding also has (category, scenario); FP counts there "
              "use the finding's own category and scenario.", ""]
    for g, rows in m["groups"].items():
        lines += [f"### {g}", ""]
        with_p = any("precision" in r for r in rows.values())
        headers = ["Value", "Defects", "TP", "FN", "Recall", "Recall CI95"]
        if with_p:
            headers += ["FP", "Precision", "Precision CI95"]
        body = []
        for value, r in rows.items():
            row = [value, r["defects"], r["tp"], r["fn"], r["recall"], r["recall_ci95"]]
            if with_p:
                row += [r.get("fp"), r.get("precision"), r.get("precision_ci95")]
            body.append(row)
        lines += table(headers, body) + [""]

    lines += ["## Per case", ""]
    body = []
    for c in m["cases"]:
        ds = c["defects"]  # one row per case; a triple lists its three defects
        body.append([c["case_id"], c["status"],
                     ", ".join(d["operator"] for d in ds) or None,
                     "; ".join(f"{d['object_id']} / {d['field']}" for d in ds) or None,
                     c["findings"], c["tp"], c["fp"], c["fn"], c["duplicate"],
                     c["known_issue"],
                     ", ".join("yes" if d["detected_location_only"] else "no" for d in ds)
                     or None])
    lines += table(["Case", "Status", "Operator", "Defect location", "Findings", "TP", "FP",
                    "FN", "Dup", "Known", "Loc-only hit"], body)

    lines += ["", "## False positives", ""]
    lines += _fp_table(m["findings"])
    known = [f for f in m["findings"] if f["outcome"] == "known_issue"]
    if known:
        lines += ["", "## Known-issue findings (not FP)", ""]
        lines += table(["Case", "Code", "Location", "Claim"],
                       [[f["case_id"], f["known_issue"], loc(f["location"]), f["claim"]]
                        for f in known])

    if m.get("clean_cases"):
        lines += ["", "## Clean cases", "",
                  "Each clean case is the unchanged baseline of one system. Its findings "
                  "count in the metrics above and are the baseline findings of the "
                  "differential view.", ""]
        lines += [f"Precision without the clean cases: "
                  f"{fmt(t.get('precision_without_clean_cases'))}. Runs scored before clean "
                  f"cases existed had no clean-case FP in the main metrics, so compare "
                  f"with this value.", ""]
        lines += table(["Case", "System", "Canonical baseline", "Status", "FP",
                        "FP on known non-defects", "Known issues"],
                       [[c["case_id"], c["system"],
                         "yes" if c["baseline_verified"] else "NO", c["status"], c["fp"],
                         c["fp_non_defect"], c["known_issue"]] for c in m["clean_cases"]])
    if "clean" in m:
        c = m["clean"]
        lines += ["", "## Clean baseline", "",
                  f"- Run: `{c['run']['dir']}`; TARA file: `{c['run']['tara_file']}`",
                  f"- Baseline TARA SHA-256 (raw): `{c['baseline_tara_sha256']}`",
                  f"- Reviewed file is the canonical baseline: "
                  f"{'yes' if c['baseline_verified'] else 'NO'}",
                  f"- Status ok / invalid_output / error: " + " / ".join(
                      str(c["reviewer"]["status_counts"][k])
                      for k in ("ok", "invalid_output", "error")),
                  f"- False positives: {c['fp']} (on known non-defects: {c['fp_non_defect']})",
                  f"- Known-issue findings (not FP): {c['known_issue']}",
                  f"- Suspected truncation: {len(c['reviewer']['suspected_truncation'])}; "
                  f"context exceeded errors: {len(c['reviewer']['context_exceeded'])}", ""]
        trunc = _truncation(c["reviewer"])
        if trunc:
            lines += trunc[1:] + [""]
        lines += _fp_table(c["findings"])
        known = [f for f in c["findings"] if f["outcome"] == "known_issue"]
        if known:
            lines += ["", "Known-issue findings:", ""]
            lines += table(["Code", "Location", "Claim"],
                           [[f["known_issue"], loc(f["location"]), f["claim"]] for f in known])
    return "\n".join(lines) + "\n"


def _independence_note(m: dict) -> str:
    note = ("Note: the Wilson intervals assume that cases are independent. ")
    if m["run"].get("temperature") == 0:
        note += ("With temperature 0 and nearly identical inputs (one baseline with one "
                 "edit per case), the outputs are strongly correlated across cases, so "
                 "the intervals are too narrow.")
    else:
        note += ("Cases built from one baseline are correlated, so the intervals are "
                 "likely too narrow.")
    return note


VIEW_TEXT = {
    "main": "ADR 0001: category and (scenario_id, object_id); field is not a condition.",
    "field_level": "Main rule plus field: the field must equal the field of the location or "
                   "an accepted location (.label and .score of one factor are one field).",
    "differential": "Main rule, but a finding (category, scenario_id, object_id, field) that "
                    "also occurs on the clean case of the same baseline (or in the "
                    "clean-baseline run) is baseline_persistent: neither TP nor FP.",
}


def _views(m: dict) -> list[str]:
    t = m["totals"]
    views = {"main": {**t, "baseline_persistent": 0, "by_operator": {
        op: r for op, r in m["groups"]["operator"].items()}}}
    for name in ("field_level", "differential"):
        if m["views"].get(name) is not None:
            views[name] = m["views"][name]
    lines = ["", "## Matching views", "",
             "The main view gives the headline metrics. The other two are reported next to "
             "it and do not replace it.", ""]
    lines += table(["View", "Rule"], [[k, VIEW_TEXT[k]] for k in views])
    lines += [""]
    lines += table(["View", "TP", "FP", "FN", "Baseline-persistent", "Known issues",
                    "Precision (95% CI)", "Recall (95% CI)"],
                   [[k, v["tp"], v["fp"], v["fn"], v["baseline_persistent"], v["known_issue"],
                     f"{fmt(v['precision'])} {fmt(v['precision_ci95'])}",
                     f"{fmt(v['recall'])} {fmt(v['recall_ci95'])}"] for k, v in views.items()])
    if "differential" not in views:
        lines += ["", "The differential view needs clean cases in the run (or --clean-run)."]
    ops = sorted({op for v in views.values() for op in v["by_operator"]})
    lines += ["", "Recall by operator:", ""]
    lines += table(["Operator"] + list(views),
                   [[op] + [_recall_cell(v["by_operator"].get(op)) for v in views.values()]
                    for op in ops])
    for name in ("field_level", "differential"):
        demoted = views.get(name, {}).get("main_tp_not_tp_here")
        if demoted:
            lines += ["", f"Main-view TPs that are not TPs in the {name} view:", ""]
            lines += table(["Case", "Outcome here", "Category", "Location", "Claim"],
                           [[d["case_id"], d["outcome"], d["category"], loc(d["location"]),
                             d["claim"]] for d in demoted])
    return lines


def _recall_cell(r: dict | None) -> str:
    if not r:
        return "–"
    return f"{r['tp']}/{r['defects']} ({fmt(r['recall'])})"


def _truncation(rv: dict) -> list[str]:
    """Cases whose input may not have reached the model in full. Their findings
    are scored as usual; this list says which results to distrust."""
    if not rv["suspected_truncation"] and not rv["context_exceeded"]:
        return []
    lines = ["", "## Suspected truncation and context errors", ""]
    lines += table(["Case", "Kind", "Detail"],
                   [[t["case_id"], f"suspected_truncation ({t['status']})",
                     "; ".join(t["reasons"])] for t in rv["suspected_truncation"]]
                   + [[e["case_id"], "context_exceeded (error)", e["error"]]
                      for e in rv["context_exceeded"]])
    return lines


def _fp_table(findings: list[dict]) -> list[str]:
    fps = [f for f in findings if f["outcome"] == "fp"]
    if not fps:
        return ["None."]
    return table(["Case", "Category", "Location", "Non-defect", "Evidence resolved", "Claim"],
                 [[f["case_id"], f["category"], loc(f["location"]), f["non_defect"],
                   evidence_cell(f), f["claim"]] for f in fps])
