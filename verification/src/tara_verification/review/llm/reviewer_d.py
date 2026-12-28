"""LLM reviewer D: decomposed review, one request per checker and object.

    python -m tara_verification.review.llm.reviewer_d plan --split-dir SPLIT \
        --config CONFIG --run-dir RUN [--checkers feasibility=v1] [--holdout-look N]
    python -m tara_verification.review.llm.reviewer_d answer --requests FILE \
        --config CONFIG --answers DIR [--base-url URL] [--shard i/n]
    python -m tara_verification.review.llm.reviewer_d assemble --run-dir RUN \
        [--answers DIR ...] [--runtime-info FILE ...]

plan reads the split (through reviewer_a.load_split, which refuses labels and
dataset roots) and writes the run directory with every distinct request.
answer sends the requests to the model and needs no other file, so it runs on
Minerva; --shard splits the work between jobs. assemble replays the stored
answers and writes the records in the reviewer A format (run_record.py), so
post-filter, hybrid and evaluation read the run unchanged. It fails if an
answer is missing.

A checker reports one category. The program sets the category and the
location's scenario and object; the model names only the field. For rationale
it names the factor, which must be a rated factor of the node (else the answer
is invalid), and the program completes it to the path of the rating. Evidence is
recorded, not enforced, as in reviewer A; list indices in evidence paths are
removed by evidence_v2.py.

A split path with a "test" component needs --test-config and a run that is
registered for it (split_ledger.py). A "holdout" path needs
--holdout-look with a number that the ledger does not hold yet, or that
stage_d.py registered for this run together with the other runs of the look.

Files of a run directory besides the reviewer A format:

    plan.json            the units of every case and the key of their request
    requests.json        the distinct requests (what answer needs)
    answers/<key>.json   the answer store (answers.py)
    cases/<id>/raw.json          every unit's answer, and where a finding came from
    cases/<id>/evidence_v2.json  evidence paths before and after evidence_v2.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Callable

from ... import __version__
from ...contract import Finding, check_finding, to_dict
from ..evidence import Documents, resolve_finding
from ..evidence_v2 import LOOKUP_VERSION, canonical_finding
from ..run_record import code_state, utc_now, write_json
from .answers import AnswerStore, MissingAnswer, exchange, from_model, from_store, request_key, \
    shard_of
from .client import ClientError, ConfigError, ModelClient, ModelConfig, make_client
from .request_config import load_request_config
from .reviewer_a import (EVIDENCE_KEYS, ReviewerError, _runtime_identity, _usage, call_records,
                         check_context, findings_schema, load_runtime_info, load_split,
                         sha256_text, strip_fences, token_summary, truncation_reasons)
from .split_ledger import DEFAULT_TEST_LEDGER, check_test_run, is_test, record_test_run
from .units import Unit, claim_units, control_units, feasibility_units, rationale_units

REVIEWER = "llm_d"
MAX_LOOKS = 3
DEFAULT_LEDGER = Path(__file__).resolve().parents[4] / "docs/experiments/holdout-looks.json"
BASE_URL_ENV = "TARA_LLM_BASE_URL"


class DecomposedError(ReviewerError):
    """Reviewer D cannot run on the given input."""


@dataclass(frozen=True)
class Checker:
    category: str
    units: Callable[[dict, dict, str], list[Unit]]
    prompts: tuple[str, ...]  # versions; a prompt file is never edited
    field_path: str = "{}"  # from the field the model names to the field of the finding


CHECKERS = {
    "feasibility": Checker("infeasible", feasibility_units, ("v1", "v2", "v3")),
    "claim": Checker("unsupported", claim_units, ("v1", "v2")),
    "rationale": Checker("contradiction", rationale_units, ("v1",),
                         "attack_potential.{}.label"),
    "control": Checker("contradiction", control_units, ("v1", "v2", "v3")),
}


def prompt_name(checker: str, version: str) -> str:
    return f"reviewer_d.{checker}.{version}.system.txt"


def load_prompt(checker: str, version: str) -> str:
    if checker not in CHECKERS:
        raise DecomposedError(f"unknown checker {checker!r}; known: {', '.join(CHECKERS)}")
    if version not in CHECKERS[checker].prompts:
        raise DecomposedError(f"unknown prompt version {version!r} of {checker}")
    path = resources.files(__package__) / "prompts" / prompt_name(checker, version)
    return path.read_text("utf-8")


# ---------------------------------------------------------------- split guard

def _read(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DecomposedError(f"cannot read {path}: {exc}") from exc


def register_look(look: int, run_ids: list[str], ledger: Path) -> None:
    """Open one holdout look for several runs. The number is used up by this call.
    Each named run of reviewer D can then be planned once under the look."""
    if not 1 <= look <= MAX_LOOKS:
        raise DecomposedError(f"the holdout look must be 1 to {MAX_LOOKS}")
    if not run_ids or len(set(run_ids)) != len(run_ids):
        raise DecomposedError("a holdout look needs run IDs, each named once")
    entries = _read(ledger) if Path(ledger).exists() else []
    if any(e["look"] == look for e in entries):
        raise DecomposedError(f"holdout look {look} is used up (see {ledger})")
    write_json(ledger, [*entries, {"look": look, "run_ids": list(run_ids), "planned": [],
                                   "registered_at": utc_now(),
                                   "commit": code_state()["commit"]}])


def check_split(split: Path, look: int | None, ledger: Path, run_id: str,
                test_config: str | None = None,
                test_ledger: Path = DEFAULT_TEST_LEDGER) -> list[dict] | None:
    """Refuse test splits without a registered, unplanned run, and holdout splits
    without a look that is unused or registered for this run (register_look) and
    not yet planned.
    Returns the ledger's entries for a holdout split, None for any other."""
    parts = {p.lower() for p in (*Path(split).parts, *Path(split).resolve().parts)}
    if is_test(split):
        if test_config is None or look is not None:
            raise DecomposedError(f"{split}: a test split needs --test-config and no look")
        check_test_run(test_config, run_id, test_ledger)
        return None
    if test_config is not None:
        raise DecomposedError(f"{split} is not a test split; drop --test-config")
    if "holdout" not in parts:
        if look is not None:
            raise DecomposedError(f"{split} is not a holdout split; drop --holdout-look")
        return None
    if look is None:
        raise DecomposedError(f"{split}: a holdout split needs --holdout-look")
    if not 1 <= look <= MAX_LOOKS:
        raise DecomposedError(f"the holdout look must be 1 to {MAX_LOOKS}")
    entries = _read(ledger) if Path(ledger).exists() else []
    for e in entries:
        if e["look"] == look and (run_id not in e.get("run_ids", ())
                                  or run_id in e["planned"]):
            raise DecomposedError(f"holdout look {look} is used up for {run_id} (see {ledger})")
    return entries


def record_look(entries: list[dict], look: int, record: dict, ledger: Path) -> None:
    """Write a planned run to the ledger: into its registered look, or as a new one."""
    run_id = record["run_id"]
    if any(e["look"] == look for e in entries):
        entries = [{**e, "planned": [*e["planned"], run_id]} if e["look"] == look else e
                   for e in entries]
    else:
        entries = [*entries, {"look": look, "run_id": run_id, "planned_at": record["planned_at"],
                              "commit": record["code"]["commit"]}]
    write_json(ledger, entries)


# ---------------------------------------------------------------- request

def build_messages(system_prompt: str, unit: Unit) -> list[dict]:
    user = "\n\n".join(f"=== {title} ===\n{text}" for title, text in unit.parts)
    return [{"role": "system", "content": system_prompt}, {"role": "user", "content": user}]


def answer_schema(fields: tuple[str, ...]) -> dict:
    item = findings_schema()["properties"]["findings"]["items"]
    evidence = json.loads(json.dumps(item["properties"]["evidence"]))
    evidence["items"]["properties"]["relation"] = {"enum": ["quote"]}
    evidence["items"]["properties"]["quote"] = {"type": "string"}
    finding = {"type": "object", "additionalProperties": False,
               "required": ["field", "claim", "evidence"],
               "properties": {"field": {"enum": list(fields)}, "claim": {"type": "string"},
                              "evidence": evidence}}
    return {"type": "object", "additionalProperties": False,
            "required": ["analysis", "findings"],
            "properties": {"analysis": {"type": "string"},
                           "findings": {"type": "array", "maxItems": 1, "items": finding}}}


def request_params(config: ModelConfig, extra: dict, fields: tuple[str, ...]) -> dict:
    params = {**config.sampling_params(), **extra}
    if config.response_format == "json_schema":
        params["response_format"] = {"type": "json_schema", "json_schema": {
            "name": "tara_checker_answer", "strict": True, "schema": answer_schema(fields)}}
    elif config.response_format == "json_object":
        params["response_format"] = {"type": "json_object"}
    return params


def retry_message(error: str) -> dict:
    return {"role": "user", "content": (
        f"Your previous answer could not be used: {error}. Answer again with exactly one JSON "
        'object {"analysis": "...", "findings": [...]} that follows the format in the '
        "instructions, and no other text.")}


def parse_answer(text: str | None, fields: list[str] | tuple[str, ...]
                 ) -> tuple[dict | None, str | None]:
    """(answer, None) or (None, error)."""
    if text is None or not text.strip():
        return None, "empty output"
    try:
        data = json.loads(strip_fences(text))
    except json.JSONDecodeError as exc:
        return None, f"output is not valid JSON: {exc}"
    if not isinstance(data, dict) or set(data) != {"analysis", "findings"}:
        return None, "output must be a JSON object with the keys analysis and findings"
    if not isinstance(data["analysis"], str) or not isinstance(data["findings"], list):
        return None, "analysis must be a string and findings a list"
    if len(data["findings"]) > 1:
        return None, "report the object at most once"
    for f in data["findings"]:
        if not isinstance(f, dict) or set(f) != {"field", "claim", "evidence"}:
            return None, "a finding must have exactly the keys field, claim and evidence"
        if f["field"] not in fields:
            return None, f"field must be one of {list(fields)}"
        if not isinstance(f["claim"], str) or not f["claim"].strip():
            return None, "claim must be a non-empty string"
        if not isinstance(f["evidence"], list) or not f["evidence"]:
            return None, "evidence must be a non-empty list"
        for e in f["evidence"]:
            if not isinstance(e, dict) or set(e) != set(EVIDENCE_KEYS):
                return None, f"an evidence item must have exactly {list(EVIDENCE_KEYS)}"
            if e["relation"] != "quote" or not isinstance(e["quote"], str) or not all(
                    e[k] is None or isinstance(e[k], str) for k in ("object_id", "field")):
                return None, "an evidence item must quote text as a string"
        problems = check_finding(Finding.from_dict(compose(f, "infeasible", "x", "x")))
        if problems:
            return None, "; ".join(problems)
    return data, None


def compose(finding: dict, category: str, scenario_id: str, object_id: str) -> dict:
    """The contract finding of a checker's finding."""
    return {"category": category,
            "location": {"scenario_id": scenario_id, "object_id": object_id,
                         "field": finding["field"]},
            "claim": finding["claim"], "evidence": finding["evidence"]}


# ---------------------------------------------------------------- plan

def plan_run(*, split_dir: Path, config_path: Path, run_dir: Path, checkers: dict[str, str],
             case_ids: list[str] | None = None, holdout_look: int | None = None,
             ledger: Path = DEFAULT_LEDGER, dataset_manifest_sha256: str | None = None,
             test_config: str | None = None, test_ledger: Path = DEFAULT_TEST_LEDGER) -> dict:
    """Write the run directory with the distinct requests. Returns config.json.

    dataset_manifest_sha256 comes from the staging script; the reviewer never
    reads a manifest."""
    run_dir = Path(run_dir)
    if not checkers:
        raise DecomposedError("no checker given")
    prompts = {name: load_prompt(name, version) for name, version in checkers.items()}
    entries = check_split(split_dir, holdout_look, ledger, run_dir.name, test_config,
                          test_ledger)
    if run_dir.exists():
        raise DecomposedError(f"{run_dir} exists; a new plan needs a new run ID")
    config, raw, extra = load_request_config(config_path)
    config_sha = hashlib.sha256(Path(config_path).read_bytes()).hexdigest()
    inputs = load_split(split_dir, case_ids=case_ids)

    requests: dict[str, dict] = {}
    plan: dict[str, list[dict]] = {}
    for cid, tara_text in inputs.cases.items():
        ctx = inputs.contexts[cid]
        tara, item = json.loads(tara_text), json.loads(ctx.item_text)
        plan[cid] = []
        for name in checkers:
            for unit in CHECKERS[name].units(tara, item, ctx.spec_text):
                messages = build_messages(prompts[name], unit)
                params = request_params(config, extra, unit.fields)
                check_context(messages, config)
                key = request_key(config_sha, messages, params)
                requests.setdefault(key, {"key": key, "checker": name,
                                          "fields": list(unit.fields), "messages": messages,
                                          "params": params})
                plan[cid].append({"checker": name, "scenario_id": unit.scenario_id,
                                  "object_id": unit.object_id, "key": key})
    units = sum(map(len, plan.values()))
    versions = ",".join(f"{n}={v}" for n, v in checkers.items())
    record = {
        "run_id": run_dir.name,
        "reviewer": REVIEWER,
        "package_version": __version__,
        "model_config": raw,
        "model_config_resolved": config.to_dict(),
        "model_config_path": str(config_path),
        "model_config_sha256": config_sha,
        # One hash over all prompts for the evaluation report; each one below.
        "prompt": {"path": "prompt/", "version": versions, "sha256": sha256_text(
            json.dumps([[n, checkers[n], prompts[n]] for n in checkers]))},
        "prompts": {n: {"path": f"prompt/{prompt_name(n, checkers[n])}", "version": checkers[n],
                        "sha256": sha256_text(prompts[n])} for n in checkers},
        "evidence_lookup_version": LOOKUP_VERSION,
        "dataset": {"split_dir": str(inputs.split_dir), "split": inputs.split_dir.name,
                    "tara_file": None, "manifest_sha256": dataset_manifest_sha256},
        "holdout_look": holdout_look,
        "input_hashes": inputs.hashes,
        "cases": list(inputs.cases),
        "requests": {"units": units, "distinct": len(requests), "cache_hits": units - len(requests)},
        "code": code_state(),
        "runtime": None,
        "planned_at": utc_now(),
    }
    if test_config is not None:
        record["test_config"] = test_config
    (run_dir / "prompt").mkdir(parents=True)
    for n, text in prompts.items():
        (run_dir / "prompt" / prompt_name(n, checkers[n])).write_text(text, "utf-8")
    write_json(run_dir / "plan.json", plan)
    write_json(run_dir / "requests.json", {
        "run_id": run_dir.name, "model_config_sha256": config_sha,
        "requests": [requests[k] for k in sorted(requests)]})
    write_json(run_dir / "config.json", record)
    if entries is not None:
        record_look(entries, holdout_look, record, ledger)
    if test_config is not None:
        record_test_run(test_config, run_dir.name, test_ledger)
    return record


# ---------------------------------------------------------------- answer

def answer_requests(*, requests_file: Path, config_sha256: str, answers: Path,
                    client: ModelClient, shard: str = "1/1", log=None,
                    problem=lambda request: lambda text: parse_answer(text, request["fields"])[1],
                    retry=retry_message) -> int:
    """Fill the answer store. Returns the number of requests without an answer.
    problem(request) gives the check of its answers, retry(error) the message
    after a refused one; reviewer B passes its own."""
    doc = _read(requests_file)
    if doc["model_config_sha256"] != config_sha256:
        raise DecomposedError(f"{requests_file} was planned with another model config")
    fetch = from_model(AnswerStore(answers), client)
    todo = shard_of(doc["requests"], shard)
    failed = 0
    for i, r in enumerate(todo, 1):
        if request_key(config_sha256, r["messages"], r["params"]) != r["key"]:
            raise DecomposedError(f"request {r['key'][:12]} does not match its key")
        try:
            attempts = exchange(r["messages"], r["params"], config_sha256, fetch,
                                problem(r), retry)
        except ClientError as exc:
            failed += 1
            note = f"{type(exc).__name__}: {exc}"
        else:
            last = attempts[-1]
            note = (f"{sum(a['completion']['latency_s'] for a in attempts):.0f} s, "
                    f"{len(attempts)} call(s)" + (f", {last['error']}" if last["error"] else ""))
        if log:
            log(f"{i}/{len(todo)} {r['key'][:12]} {r['checker']}: {note}")
    return failed


# ---------------------------------------------------------------- assemble

def _reasoning(completion: dict) -> str:
    try:
        return completion["raw"]["choices"][0]["message"].get("reasoning_content") or ""
    except (KeyError, IndexError, TypeError, AttributeError):
        return ""


def assemble_run(*, run_dir: Path, answers: list[Path] = (), runtimes: list[dict] = ()) -> dict:
    """Merge the answers of the jobs into the run and write the case records.
    Returns summary.json."""
    run_dir = Path(run_dir)
    record, plan = _read(run_dir / "config.json"), _read(run_dir / "plan.json")
    doc = _read(run_dir / "requests.json")
    if record.get("reviewer") != REVIEWER:
        raise DecomposedError(f"{run_dir} is not a planned reviewer D run")
    runtimes = list(runtimes) or record.get("runtimes") or []
    if len({json.dumps(_runtime_identity(r), sort_keys=True) for r in runtimes}) > 1:
        raise DecomposedError("the jobs used different model files or llama.cpp images")
    inputs = load_split(Path(record["dataset"]["split_dir"]), case_ids=record["cases"])
    if inputs.hashes != record["input_hashes"]:
        raise DecomposedError("the split differs from the one the run was planned on")
    store = AnswerStore(run_dir / "answers")
    for d in answers:
        if not Path(d).is_dir():
            raise DecomposedError(f"{d} is not an answer directory")
        try:
            store.merge(d)
        except (MissingAnswer, ValueError) as exc:
            raise DecomposedError(str(exc)) from exc

    sha = record["model_config_sha256"]
    marker = (record["model_config"].get("request_extra") or {}).get("reasoning_budget_message")
    done, missing = {}, 0
    for r in doc["requests"]:
        try:
            done[r["key"]] = _result(r, sha, store, marker)
        except MissingAnswer:
            missing += 1
    if missing:
        raise DecomposedError(f"{missing} of {len(doc['requests'])} requests have no answer")

    context_tokens = record["model_config_resolved"]["context_tokens"]
    counted: set[str] = set()
    statuses = []
    for cid, units in plan.items():
        statuses.append(_write_case(run_dir / "cases" / cid, cid, units, done, counted,
                                    inputs, context_tokens))
    summary = {
        "run_id": run_dir.name, "reviewer": REVIEWER, "cases": len(plan),
        "status_counts": {k: sum(s["status"] == k for s in statuses)
                          for k in ("ok", "invalid_output", "error")},
        "findings": sum(s["n_findings"] for s in statuses),
        "distinct_requests_with_finding": sum(bool(x["answer"] and x["answer"]["findings"])
                                              for x in done.values()),
        "requests": {**record["requests"],
                     "invalid": sum(x["answer"] is None for x in done.values()),
                     "retried": sum(len(x["attempts"]) > 1 for x in done.values()),
                     "budget_stops": sum(x["budget_stop"] for x in done.values())},
        "model_calls": sum(s["model_calls"] for s in statuses),
        "latency_s": round(sum(s["latency_s"] for s in statuses), 3),
        "suspected_truncation_cases": [s["case_id"] for s in statuses
                                       if s["suspected_truncation"]],
        "tokens": token_summary(statuses)}
    write_json(run_dir / "summary.json", summary)
    write_json(run_dir / "config.json", {
        **record, "runtime": runtimes[0] if runtimes else None, "runtimes": runtimes,
        "assembled_at": utc_now(), "assembled_with": code_state()})
    return summary


def _result(request: dict, sha: str, store: AnswerStore, marker: str | None) -> dict:
    attempts = exchange(request["messages"], request["params"], sha, from_store(store),
                        lambda text: parse_answer(text, request["fields"])[1], retry_message)
    last = attempts[-1]
    answer, error = parse_answer(last["completion"]["content"], request["fields"])
    return {"checker": request["checker"], "attempts": attempts, "answer": answer,
            "error": error,
            "budget_stop": bool(marker) and any(
                marker.strip() in _reasoning(a["completion"]) for a in attempts)}


def _write_case(case_dir: Path, cid: str, units: list[dict], done: dict, counted: set[str],
                inputs, context_tokens: int) -> dict:
    """Write the records of one case. Calls, tokens and latency of a request
    count in the first case that uses it."""
    ctx = inputs.contexts[cid]
    docs = Documents.from_texts(inputs.cases[cid], ctx.item_text, ctx.spec_text)
    findings, paths, raw, fresh, calls, reasons, errors = [], [], [], [], [], [], []
    for u in units:
        x = done[u["key"]]
        responses = [a["completion"] for a in x["attempts"]]
        records = call_records([{"messages": a["messages"]} for a in x["attempts"]], responses)
        reasons += [f"{u['checker']} {u['object_id']}: {r}"
                    for r in truncation_reasons(records, context_tokens)]
        cached = u["key"] in counted
        if not cached:
            counted.add(u["key"])
            fresh += responses
            calls += records
        if x["answer"] is None:
            errors.append(f"{u['checker']} {u['object_id']}: {x['error']}")
        index = None
        for f in x["answer"]["findings"] if x["answer"] else []:
            checker = CHECKERS[u["checker"]]
            composed = compose({**f, "field": checker.field_path.format(f["field"])},
                               checker.category, u["scenario_id"], u["object_id"])
            composed, records_v2 = canonical_finding(composed, docs)
            index = len(findings)
            findings.append(to_dict(Finding.from_dict(composed)))
            paths.append(records_v2)
        raw.append({**u, "cached": cached, "keys": [a["key"] for a in x["attempts"]],
                    "answer": x["answer"], "error": x["error"],
                    "budget_stop": x["budget_stop"], "finding_index": index})
    status = {
        "case_id": cid, "status": "invalid_output" if errors else "ok",
        "error": "; ".join(errors) or None,
        "retried": any(len(done[u["key"]]["attempts"]) > 1 for u in units),
        "model_calls": len(calls), "units": len(units),
        "cache_hits": sum(r["cached"] for r in raw),
        "estimated_input_tokens": sum(c["estimated_input_tokens"] for c in calls),
        **_usage(fresh), "calls": calls,
        "suspected_truncation": bool(reasons), "truncation_reasons": reasons,
        "n_findings": len(findings), "n_dropped": 0}
    write_json(case_dir / "raw.json", {"case_id": cid, "units": raw})
    write_json(case_dir / "findings.json", {
        "case_id": cid, "findings": findings, "dropped": [],
        "invalid_output": status["error"]})
    write_json(case_dir / "evidence.json", {"case_id": cid, "findings": [
        resolve_finding(Finding.from_dict(f), docs) for f in findings]})
    write_json(case_dir / "evidence_v2.json", {"case_id": cid, "findings": paths})
    write_json(case_dir / "status.json", status)
    return status


# ---------------------------------------------------------------- command line

def parse_checkers(text: str) -> dict[str, str]:
    out = {}
    for part in (p.strip() for p in text.split(",") if p.strip()):
        name, _, version = part.partition("=")
        load_prompt(name, version or "v1")  # refuses unknown names
        out[name] = version or "v1"
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m tara_verification.review.llm.reviewer_d",
                                description="LLM reviewer D: plan, answer and assemble a "
                                            "decomposed review. Never reads labels.")
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("plan", help="write the distinct requests of a split")
    a.add_argument("--split-dir", required=True, type=Path)
    a.add_argument("--config", required=True, type=Path)
    a.add_argument("--run-dir", required=True, type=Path)
    a.add_argument("--checkers", default="feasibility=v1",
                   help="comma-separated <checker>=<prompt version>")
    a.add_argument("--cases", help="comma-separated case IDs (default: all)")
    a.add_argument("--holdout-look", type=int)
    a.add_argument("--test-config")
    a = sub.add_parser("answer", help="send the requests to the model")
    a.add_argument("--requests", required=True, type=Path)
    a.add_argument("--config", required=True, type=Path)
    a.add_argument("--answers", required=True, type=Path)
    a.add_argument("--base-url", default=os.environ.get(BASE_URL_ENV))
    a.add_argument("--shard", default="1/1")
    a = sub.add_parser("assemble", help="write the case records from the answers")
    a.add_argument("--run-dir", required=True, type=Path)
    a.add_argument("--answers", type=Path, nargs="*", default=[])
    a.add_argument("--runtime-info", type=Path, nargs="*", default=[])
    args = p.parse_args(argv)

    def log(message: str) -> None:
        print(message, file=sys.stderr, flush=True)

    try:
        if args.command == "plan":
            cases = [c.strip() for c in args.cases.split(",")] if args.cases else None
            r = plan_run(split_dir=args.split_dir, config_path=args.config,
                         run_dir=args.run_dir, checkers=parse_checkers(args.checkers),
                         case_ids=cases, holdout_look=args.holdout_look,
                         test_config=args.test_config)
            log(f"planned {args.run_dir}: {len(r['cases'])} cases, {r['requests']}")
        elif args.command == "answer":
            config, _, _ = load_request_config(args.config, base_url=args.base_url)
            if config.backend == "openai" and not config.base_url:
                raise ConfigError("answer needs --base-url")
            failed = answer_requests(
                requests_file=args.requests,
                config_sha256=hashlib.sha256(args.config.read_bytes()).hexdigest(),
                answers=args.answers, client=make_client(config), shard=args.shard, log=log)
            log(f"{failed} request(s) without an answer")
            return 1 if failed else 0
        else:
            s = assemble_run(run_dir=args.run_dir, answers=args.answers,
                             runtimes=[load_runtime_info(f) for f in args.runtime_info])
            log(f"run {args.run_dir}: {s['cases']} cases, {s['findings']} findings, "
                f"{s['requests']}")
    except (ConfigError, ReviewerError, ValueError) as exc:
        log(f"error: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
