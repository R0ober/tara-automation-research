"""LLM reviewer B for reviewer D: check each finding with a scoped input (b3).

    python -m tara_verification.review.llm.reviewer_b_scoped plan --source RUN \
        --split-dir SPLIT --config CONFIG --run-dir RUN [--test-config T3]
    python -m tara_verification.review.llm.reviewer_b_scoped answer --requests FILE \
        --config CONFIG --answers DIR [--base-url URL] [--shard i/n]
    python -m tara_verification.review.llm.reviewer_b_scoped assemble --run-dir RUN \
        [--answers DIR ...] [--runtime-info FILE ...]

The source run is a combined run of reviewer D (combine.py), usually after the
post-filter. One request holds both documents in full, the object and the TARA
context that the checker saw (units.py), and one finding with the result of
its evidence check. Without the whole TARA, equal findings on equal objects
share a request across cases (answers.py). plan and assemble run on the
laptop, answer on Minerva, as for reviewer D.

Verdict schema, parsing and the effective decision are those of reviewer_b.py,
version v2. Two additions in assemble: list indices are removed from B's
evidence paths (evidence_v2.py), and if B moves a finding to the category,
object and field of another kept finding of the case, the later one is dropped
("merged").

A split path with a "test" component needs --test-config and a run that is
registered for it (split_ledger.py). A holdout split needs a source
run that was planned under a holdout look; the look is copied to the record.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from importlib import resources
from pathlib import Path

from ... import __version__
from ...contract import Finding
from ..evidence import Documents, resolve_finding
from ..evidence_v2 import LOOKUP_VERSION, canonical_finding
from ..run_record import code_state, utc_now, write_json
from .answers import AnswerStore, MissingAnswer, exchange, from_store, request_key
from .client import ConfigError, make_client
from .combine import place
from .request_config import load_request_config
from .reviewer_a import (ReviewerError, _runtime_identity, _usage, call_records, check_context,
                         load_runtime_info, load_split, sha256_text, token_summary,
                         truncation_reasons)
from .reviewer_b import (EFFECTIVE, KEPT, VerifierError, effective_decision, finding_block,
                         load_source_run, parse_verdict, request_params, retry_message)
from .reviewer_d import (BASE_URL_ENV, CHECKERS, _read, _reasoning, answer_requests)
from .split_ledger import DEFAULT_TEST_LEDGER, check_test_run, is_test, record_test_run
from .units import Unit

REVIEWER = "llm_b_scoped"
ANSWER_FORMAT = "v2"  # verdict fields and evidence rules of reviewer_b.py
PROMPTS = {"b3": "reviewer_b.v3.system.txt"}
DEFAULT_PROMPT = "b3"
DECISIONS = (*EFFECTIVE, "merged")


def load_prompt(version: str) -> str:
    if version not in PROMPTS:
        raise VerifierError(f"unknown scoped prompt {version!r}; known: {', '.join(PROMPTS)}")
    return (resources.files(__package__) / "prompts" / PROMPTS[version]).read_text("utf-8")


# ---------------------------------------------------------------- request

def case_units(tara: dict, item: dict, spec: str, checkers: list[str]) -> dict[tuple, Unit]:
    """(category, scenario, object, field of the finding) -> the checker's unit."""
    out = {}
    for name in checkers:
        c = CHECKERS[name]
        for u in c.units(tara, item, spec):
            for f in u.fields:
                out[(c.category, u.scenario_id, u.object_id, c.field_path.format(f))] = u
    return out


def build_messages(system_prompt: str, unit: Unit, item_text: str, spec_text: str,
                   finding: dict, resolution: dict | None) -> list[dict]:
    (_, obj), (_, context) = unit.parts[:2]
    parts = (("ITEM DEFINITION", item_text.rstrip()),
             ("FUNCTIONAL SPECIFICATION", spec_text.rstrip()),
             ("TARA EXCERPT: OBJECT OF THE FINDING", obj),
             ("TARA EXCERPT: CONTEXT", context),
             ("FINDING TO CHECK", finding_block(finding, resolution)))
    user = "\n\n".join(f"=== {title} ===\n{text}" for title, text in parts)
    return [{"role": "system", "content": system_prompt}, {"role": "user", "content": user}]


def check_split(split: Path, look: int | None, run_id: str, test_config: str | None = None,
                test_ledger: Path = DEFAULT_TEST_LEDGER) -> None:
    parts = {p.lower() for p in (*Path(split).parts, *Path(split).resolve().parts)}
    if is_test(split):
        if test_config is None:
            raise VerifierError(f"{split}: a test split needs --test-config")
        check_test_run(test_config, run_id, test_ledger)
        return
    if test_config is not None:
        raise VerifierError(f"{split} is not a test split; drop --test-config")
    if "holdout" in parts and look is None:
        raise VerifierError(f"{split}: the source run has no holdout look")


# ---------------------------------------------------------------- plan

def plan_run(*, source: Path, split_dir: Path, config_path: Path, run_dir: Path,
             prompt_version: str = DEFAULT_PROMPT, test_config: str | None = None,
             test_ledger: Path = DEFAULT_TEST_LEDGER) -> dict:
    """Write the run directory with the distinct requests. Returns config.json."""
    run_dir = Path(run_dir)
    prompt = load_prompt(prompt_version)
    src = load_source_run(source)
    checkers = list(src["config"].get("prompts") or {})
    if not checkers or set(checkers) - set(CHECKERS):
        raise VerifierError(f"{source} is not a run of reviewer D")
    look = src["config"].get("holdout_look")
    check_split(split_dir, look, run_dir.name, test_config, test_ledger)
    if run_dir.exists():
        raise VerifierError(f"{run_dir} exists; a new plan needs a new run ID")
    config, raw, extra = load_request_config(config_path)
    config_sha = hashlib.sha256(Path(config_path).read_bytes()).hexdigest()
    inputs = load_split(split_dir, case_ids=list(src["cases"]))
    if inputs.hashes != src["config"]["input_hashes"]:
        raise VerifierError(f"{split_dir} differs from the input the source run reviewed")
    params = {**request_params(config, ANSWER_FORMAT), **extra}
    requests: dict[str, dict] = {}
    plan: dict[str, list[dict]] = {}
    for cid, case in src["cases"].items():
        ctx = inputs.contexts[cid]
        units = case_units(json.loads(inputs.cases[cid]), json.loads(ctx.item_text),
                           ctx.spec_text, checkers)
        plan[cid] = []
        for f, resolution in zip(case["findings"], case["evidence"]):
            loc = f["location"]
            unit = units.get((f["category"], loc["scenario_id"], loc["object_id"], loc["field"]))
            if unit is None:
                raise VerifierError(f"{cid}: no checker has a unit for {f['category']} {loc}")
            messages = build_messages(prompt, unit, ctx.item_text, ctx.spec_text, f, resolution)
            check_context(messages, config)
            key = request_key(config_sha, messages, params)
            requests.setdefault(key, {"key": key, "checker": "reviewer_b", "fields": [],
                                      "messages": messages, "params": params})
            plan[cid].append({"key": key, "finding": f, "resolution": resolution,
                              "source_status": case["status"].get("status"),
                              "source_error": case["status"].get("error")})
    n = sum(map(len, plan.values()))
    sc = src["config"]
    record = {
        "run_id": run_dir.name, "reviewer": REVIEWER, "package_version": __version__,
        "source_run": {k: sc.get(k) for k in ("run_id", "reviewer", "prompt", "prompts",
                                              "postfilter", "overlap", "combined_from")}
        | {"dir": str(source)},
        "model_config": raw, "model_config_resolved": config.to_dict(),
        "model_config_path": str(config_path), "model_config_sha256": config_sha,
        "prompt": {"path": f"prompt/{PROMPTS[prompt_version]}", "version": prompt_version,
                   "sha256": sha256_text(prompt)},
        "evidence_lookup_version": LOOKUP_VERSION,
        "dataset": sc["dataset"], "holdout_look": look,
        "input_hashes": inputs.hashes, "cases": list(src["cases"]),
        "source_status": {cid: {k: c["status"].get(k) for k in ("status", "error")}
                          for cid, c in src["cases"].items()},
        "requests": {"units": n, "distinct": len(requests), "cache_hits": n - len(requests)},
        "code": code_state(), "runtime": None, "planned_at": utc_now()}
    if test_config is not None:
        record["test_config"] = test_config
    (run_dir / "prompt").mkdir(parents=True)
    (run_dir / "prompt" / PROMPTS[prompt_version]).write_text(prompt, "utf-8")
    write_json(run_dir / "plan.json", plan)
    write_json(run_dir / "requests.json", {
        "run_id": run_dir.name, "model_config_sha256": config_sha,
        "requests": [requests[k] for k in sorted(requests)]})
    write_json(run_dir / "config.json", record)
    if test_config is not None:
        record_test_run(test_config, run_dir.name, test_ledger)
    return record


# ---------------------------------------------------------------- answer

def verdict_problem(text: str | None) -> str | None:
    return parse_verdict(text, ANSWER_FORMAT)[1]


def verdict_retry(error: str) -> dict:
    return retry_message(error, ANSWER_FORMAT)


# ---------------------------------------------------------------- assemble

def assemble_run(*, run_dir: Path, answers: list[Path] = (), runtimes: list[dict] = ()) -> dict:
    """Merge the answers of the jobs, decide, and write the case records."""
    run_dir = Path(run_dir)
    record, plan = _read(run_dir / "config.json"), _read(run_dir / "plan.json")
    requests = _read(run_dir / "requests.json")["requests"]
    if len({json.dumps(_runtime_identity(r)) for r in runtimes}) > 1:
        raise VerifierError("the jobs used different model files or llama.cpp images")
    inputs = load_split(Path(record["dataset"]["split_dir"]), case_ids=record["cases"])
    if inputs.hashes != record["input_hashes"]:
        raise VerifierError("the split differs from the one the run was planned on")
    store = AnswerStore(run_dir / "answers")
    for d in answers:
        if not Path(d).is_dir():
            raise VerifierError(f"{d} is not an answer directory")
        try:
            store.merge(d)
        except (MissingAnswer, ValueError) as exc:
            raise VerifierError(str(exc)) from exc
    marker = (record["model_config"].get("request_extra") or {}).get("reasoning_budget_message")
    done, missing = {}, 0
    for r in requests:
        try:
            attempts = exchange(r["messages"], r["params"], record["model_config_sha256"],
                                from_store(store), verdict_problem, verdict_retry)
        except MissingAnswer:
            missing += 1
            continue
        verdict, error = parse_verdict(attempts[-1]["completion"]["content"], ANSWER_FORMAT)
        done[r["key"]] = {"attempts": attempts, "verdict": verdict, "error": error,
                          "budget_stop": bool(marker) and any(
                              marker.strip() in _reasoning(a["completion"]) for a in attempts)}
    if missing:
        raise VerifierError(f"{missing} of {len(requests)} requests have no answer")
    counted: set[str] = set()
    statuses = [_write_case(run_dir / "cases" / cid, cid, rows, done, counted, inputs, record)
                for cid, rows in plan.items()]
    summary = {
        "run_id": run_dir.name, "reviewer": REVIEWER, "cases": len(plan),
        "source_run_id": record["source_run"]["run_id"],
        "status_counts": {k: sum(s["status"] == k for s in statuses)
                          for k in ("ok", "invalid_output", "error")},
        "source_findings": sum(s["n_source_findings"] for s in statuses),
        "findings": sum(s["n_findings"] for s in statuses),
        "decisions": {k: sum(s["decisions"][k] for s in statuses) for k in DECISIONS},
        "requests": {**record["requests"],
                     "invalid": sum(x["verdict"] is None for x in done.values()),
                     "retried": sum(len(x["attempts"]) > 1 for x in done.values()),
                     "budget_stops": sum(x["budget_stop"] for x in done.values())},
        "model_calls": sum(s["model_calls"] for s in statuses),
        "latency_s": round(sum(s["latency_s"] for s in statuses), 3),
        "suspected_truncation_cases": [s["case_id"] for s in statuses
                                       if s["suspected_truncation"]],
        "tokens": token_summary(statuses)}
    write_json(run_dir / "summary.json", summary)
    write_json(run_dir / "config.json", {
        **record, "runtime": runtimes[0] if runtimes else None, "runtimes": list(runtimes),
        "assembled_at": utc_now(), "assembled_with": code_state()})
    return summary


def decide(finding: dict, verdict: dict | None, docs: Documents) -> dict:
    """The effective decision of reviewer_b.py on evidence with canonical paths."""
    paths: list[dict] = []
    if verdict is not None:
        fixed, paths = canonical_finding({"evidence": verdict["evidence"]}, docs)
        verdict = {**verdict, "evidence": fixed["evidence"]}
    effective, out, resolutions, problems = effective_decision(finding, verdict, docs)
    return {"effective": effective, "finding": out, "b_evidence": resolutions,
            "b_evidence_paths": paths, "problems": problems}


def _write_case(case_dir: Path, cid: str, rows: list[dict], done: dict, counted: set[str],
                inputs, record: dict) -> dict:
    ctx = inputs.contexts[cid]
    docs = Documents.from_texts(inputs.cases[cid], ctx.item_text, ctx.spec_text)
    verdicts, kept, places, fresh, calls, reasons = [], [], set(), [], [], []
    for i, row in enumerate(rows):
        x = done[row["key"]]
        responses = [a["completion"] for a in x["attempts"]]
        records = call_records([{"messages": a["messages"]} for a in x["attempts"]], responses)
        reasons += [f"finding {i}: {r}" for r in truncation_reasons(
            records, record["model_config_resolved"]["context_tokens"])]
        cached = row["key"] in counted
        if not cached:
            counted.add(row["key"])
            fresh += responses
            calls += records
        d = decide(row["finding"], x["verdict"], docs)
        if d["effective"] in KEPT:
            where = (d["finding"]["category"], *place(d["finding"]))
            if where in places:
                d = {**d, "effective": "merged", "finding": None}
            else:
                places.add(where)
                kept.append(d["finding"])
        verdicts.append({"index": i, "key": row["key"], "cached": cached,
                         "source_finding": row["finding"],
                         "source_resolution": row["resolution"], "verdict": x["verdict"],
                         "parse_error": x["error"], "retried": len(x["attempts"]) > 1,
                         "budget_stop": x["budget_stop"], **d})
    source = record["source_status"][cid]
    status = {
        # B never changes whether the output of the checkers was valid.
        "case_id": cid, "status": source["status"], "error": source["error"],
        "retried": any(v["retried"] for v in verdicts), "model_calls": len(calls),
        "estimated_input_tokens": sum(c["estimated_input_tokens"] for c in calls),
        **_usage(fresh), "calls": calls, "suspected_truncation": bool(reasons),
        "truncation_reasons": reasons, "n_findings": len(kept),
        "n_source_findings": len(rows), "n_dropped": 0,
        "decisions": {k: sum(v["effective"] == k for v in verdicts) for k in DECISIONS}}
    write_json(case_dir / "verdicts.json", {"case_id": cid, "verdicts": verdicts})
    write_json(case_dir / "findings.json", {"case_id": cid, "findings": kept, "dropped": [],
                                            "invalid_output": None})
    write_json(case_dir / "evidence.json", {"case_id": cid, "findings": [
        resolve_finding(Finding.from_dict(f), docs) for f in kept]})
    write_json(case_dir / "status.json", status)
    return status


# ---------------------------------------------------------------- command line

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.review.llm.reviewer_b_scoped",
        description="Reviewer B with a scoped input for runs of reviewer D. Never reads labels.")
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("plan")
    a.add_argument("--source", required=True, type=Path)
    a.add_argument("--split-dir", required=True, type=Path)
    a.add_argument("--config", required=True, type=Path)
    a.add_argument("--run-dir", required=True, type=Path)
    a.add_argument("--prompt", default=DEFAULT_PROMPT)
    a.add_argument("--test-config")
    a = sub.add_parser("answer")
    a.add_argument("--requests", required=True, type=Path)
    a.add_argument("--config", required=True, type=Path)
    a.add_argument("--answers", required=True, type=Path)
    a.add_argument("--base-url", default=os.environ.get(BASE_URL_ENV))
    a.add_argument("--shard", default="1/1")
    a = sub.add_parser("assemble")
    a.add_argument("--run-dir", required=True, type=Path)
    a.add_argument("--answers", type=Path, nargs="*", default=[])
    a.add_argument("--runtime-info", type=Path, nargs="*", default=[])
    args = p.parse_args(argv)

    def log(message: str) -> None:
        print(message, file=sys.stderr, flush=True)

    try:
        if args.command == "plan":
            r = plan_run(source=args.source, split_dir=args.split_dir, config_path=args.config,
                         run_dir=args.run_dir, prompt_version=args.prompt,
                         test_config=args.test_config)
            log(f"planned {args.run_dir}: {len(r['cases'])} cases, {r['requests']}")
        elif args.command == "answer":
            config, _, _ = load_request_config(args.config, base_url=args.base_url)
            if config.backend == "openai" and not config.base_url:
                raise ConfigError("answer needs --base-url")
            failed = answer_requests(
                requests_file=args.requests,
                config_sha256=hashlib.sha256(args.config.read_bytes()).hexdigest(),
                answers=args.answers, client=make_client(config), shard=args.shard, log=log,
                problem=lambda request: verdict_problem, retry=verdict_retry)
            log(f"{failed} request(s) without an answer")
            return 1 if failed else 0
        else:
            s = assemble_run(run_dir=args.run_dir, answers=args.answers,
                             runtimes=[load_runtime_info(f) for f in args.runtime_info])
            log(f"run {args.run_dir}: {s['source_findings']} findings in, {s['findings']} kept, "
                f"{s['decisions']}, {s['requests']}")
    except (ConfigError, ReviewerError, ValueError) as exc:
        log(f"error: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
