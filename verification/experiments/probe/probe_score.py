"""Score a fetched probe run on the laptop.

    python verification/experiments/probe/probe_score.py --run-id ID [--output DIR]

Reads runs/probe/<run-id>/key.json, the responses (default:
runs/probe/<run-id>/output) and the labels, and writes score.json and
report.md next to the key. Whether a detection has the right reason is judged
by reading; the report lists the claims for that.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFICATION = HERE.parents[1]
sys.path[:0] = [str(HERE), str(VERIFICATION / "src")]

from probe_context import ProbeError, check_split, load_case  # noqa: E402
from tara_verification.contract import Finding, Label  # noqa: E402
from tara_verification.evaluation.match import match_case  # noqa: E402
from tara_verification.review.evidence import Documents, resolve_finding  # noqa: E402
from tara_verification.review.llm.reviewer_a import parse_output, strip_fences  # noqa: E402
from tara_verification.review.run_record import write_json  # noqa: E402

NGRAM = 8
REPEAT_FLAG = 0.2
BUDGET_MARK = "The thinking budget is used up."


def repeated_share(text: str, n: int = NGRAM) -> float:
    """Share of the n-word sequences of a text that occur more than once."""
    words = (text or "").split()
    grams = Counter(tuple(words[i:i + n]) for i in range(len(words) - n + 1))
    total = sum(grams.values())
    return sum(c for c in grams.values() if c > 1) / total if total else 0.0


def parse_answer(text: str | None) -> dict:
    """{"analysis", "findings", "dropped", "error"} of one answer."""
    bad = {"analysis": "", "findings": [], "dropped": 0}
    if not (text or "").strip():
        return {**bad, "error": "empty output"}
    try:
        data = json.loads(strip_fences(text))
    except json.JSONDecodeError as exc:
        return {**bad, "error": f"output is not valid JSON: {exc}"}
    if not isinstance(data, dict) or not isinstance(data.get("analysis"), str):
        return {**bad, "error": "output has no analysis"}
    analysis = data.pop("analysis")
    parsed = parse_output(json.dumps(data))
    return {"analysis": analysis, "findings": parsed.findings if parsed.valid else [],
            "dropped": len(parsed.dropped), "error": parsed.error}


def score_request(pos: dict, response: dict | None, split: Path) -> dict:
    out = {**pos, "error": None, "valid": False, "findings": [], "detected": False,
           "quotes": 0, "quotes_resolved": 0}
    if response is None:
        return {**out, "error": "no response"}
    if response["error"]:
        return {**out, "error": response["error"]}
    c = response["completion"]
    choice = c["raw"]["choices"][0]
    reasoning = choice["message"].get("reasoning_content") or ""
    answer = parse_answer(c["content"])
    case = load_case(split, pos["case_id"])
    docs = Documents.from_texts(case.tara_text, case.item_text, case.spec_text)
    evidence = [e for f in answer["findings"]
                for e in resolve_finding(Finding.from_dict(f), docs)["evidence"]]
    if pos["role"] == "defect":
        label = Label.from_dict(json.loads(
            (split.parent / "labels" / f"{pos['case_id']}.json").read_text("utf-8")))
        label = dataclasses.replace(label, defects=tuple(
            d for d in label.defects if d.defect_id == pos["defect_id"]))
        out["detected"] = match_case(label, answer["findings"], None).tp > 0
    length = choice.get("finish_reason") == "length"
    shares = {"analysis": round(repeated_share(answer["analysis"] or c["content"] or ""), 3),
              "reasoning": round(repeated_share(reasoning), 3)}
    thinking_ok = (bool(reasoning.strip()) == (pos["thinking"] == "on")
                   and "<think>" not in (c["content"] or ""))
    return {**out, "valid": answer["error"] is None, "parse_error": answer["error"],
            "analysis": answer["analysis"], "findings": answer["findings"],
            "dropped": answer["dropped"], "quotes": len(evidence),
            "quotes_resolved": sum(e["resolved"] for e in evidence),
            "stopped_at_max_tokens": length, "repeated_share": shares,
            "repetition_flag": length or max(shares.values()) > REPEAT_FLAG,
            "thinking_ok": thinking_ok, "budget_stop": BUDGET_MARK in reasoning,
            "schema_dropped_by_server": c["response_format_fallback"],
            "reasoning_chars": len(reasoning), "content": c["content"],
            "reasoning": reasoning, "latency_s": round(c["latency_s"], 1),
            "completion_tokens": (c["usage"] or {}).get("completion_tokens"),
            "prompt_tokens": (c["usage"] or {}).get("prompt_tokens")}


def arm(r: dict) -> tuple:
    return (r["thinking"], r["sampling"], "schema" if r["schema"] else "no schema", r["seed"])


def summarize(results: list[dict]) -> list[dict]:
    rows = []
    for a in sorted({arm(r) for r in results}):
        rs = [r for r in results if arm(r) == a and r["repeat"] == 0]
        defects = [r for r in rs if r["role"] == "defect"]
        controls = [r for r in rs if r["role"] == "control"]
        rows.append({
            "arm": list(a), "requests": len(rs),
            "detected": sum(r["detected"] for r in defects), "defects": len(defects),
            "controls_with_findings": sum(bool(r["findings"]) for r in controls),
            "controls": len(controls),
            "control_findings": sum(len(r["findings"]) for r in controls),
            "invalid": sum(not r["valid"] for r in rs),
            "repetition_flags": sum(r.get("repetition_flag", False) for r in rs),
            "thinking_wrong": sum(not r.get("thinking_ok", False) for r in rs),
            "budget_stops": sum(r.get("budget_stop", False) for r in rs),
            "quotes_resolved": sum(r["quotes_resolved"] for r in rs),
            "quotes": sum(r["quotes"] for r in rs),
            "completion_tokens": sum(r.get("completion_tokens") or 0 for r in rs),
            "latency_s": round(sum(r.get("latency_s") or 0 for r in rs), 1)})
    return rows


def repeats(results: list[dict]) -> list[dict]:
    first = {(r["case_id"], r["object_id"], arm(r)): r for r in results if r["repeat"] == 0}
    return [{"case_id": r["case_id"], "object_id": r["object_id"], "arm": list(arm(r)),
             "same_content": r.get("content") == f.get("content"),
             "same_reasoning": r.get("reasoning") == f.get("reasoning")}
            for r in results if r["repeat"]
            for f in [first[(r["case_id"], r["object_id"], arm(r))]]]


def report(key: dict, rows: list[dict], again: list[dict], results: list[dict]) -> str:
    out = [f"# Probe run {key['run']['run_id']} ({key['model']})", "",
           "| Thinking | Sampling | Format | Seed | Detected | Controls with findings | "
           "Control findings | Invalid | Repetition flags | Thinking wrong | Budget stops | "
           "Quotes resolved | Tokens | Time (s) |", "|" + "---|" * 14]
    for r in rows:
        out.append("| " + " | ".join(str(x) for x in (
            *r["arm"], f"{r['detected']}/{r['defects']}",
            f"{r['controls_with_findings']}/{r['controls']}", r["control_findings"],
            r["invalid"], r["repetition_flags"], r["thinking_wrong"], r["budget_stops"],
            f"{r['quotes_resolved']}/{r['quotes']}", r["completion_tokens"],
            r["latency_s"])) + " |")
    if again:
        out += ["", "Repeated requests:", ""] + [
            f"- {x['case_id']} {x['object_id']} {x['arm']}: same answer {x['same_content']}, "
            f"same reasoning {x['same_reasoning']}" for x in again]
    out += ["", "## Answers", ""]
    for r in sorted(results, key=lambda r: (arm(r), r["role"], r["case_id"], r["object_id"],
                                            r["repeat"])):
        out.append(f"- {arm(r)} {r['role']} {r['case_id']} {r['object_id']}: "
                   f"detected {r['detected']}, error {r['error'] or r.get('parse_error')}")
        out += [f"  - {f['category']} {f['location']['object_id']} {f['location']['field']}: "
                f"{f['claim']}" for f in r["findings"]]
    return "\n".join(out) + "\n"


def score(run_dir: Path, output: Path | None = None) -> list[dict]:
    key = json.loads((run_dir / "key.json").read_text("utf-8"))
    split = check_split(Path(key["split"]))
    output = output or run_dir / "output"
    if not (output / "responses").is_dir():
        raise ProbeError(f"{output} has no responses")
    results = []
    for rid, pos in key["requests"].items():
        path = output / "responses" / f"{rid}.json"
        response = json.loads(path.read_text("utf-8")) if path.exists() else None
        results.append({"id": rid, **score_request(pos, response, split)})
    rows, again = summarize(results), repeats(results)
    write_json(run_dir / "score.json", {"run": key["run"], "model": key["model"], "arms": rows,
                                        "repeats": again, "results": results})
    (run_dir / "report.md").write_text(report(key, rows, again, results), "utf-8")
    return rows


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run-id", required=True)
    p.add_argument("--output", type=Path)
    a = p.parse_args(argv)
    run_dir = VERIFICATION / "runs" / "probe" / a.run_id
    try:
        score(run_dir, a.output)
    except ProbeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {run_dir / 'report.md'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
