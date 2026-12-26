"""LLM reviewer B: check each finding of a reviewer run, one request per finding.

The source run is usually a reviewer A run. A rule reviewer run has the same
format and can be checked too; it measures how often B drops a real defect.

B reads the source run (config.json and, per case, findings.json,
evidence.json and status.json) and the split the source run reviewed (through
reviewer_a.load_split, which refuses labels and dataset roots). Each request
holds the three documents, as for A, followed by one finding and the result
of A's evidence check. B sees no other finding of the case.

B answers keep, drop or recategorize. The effective decision:
- "drop": the finding is removed.
- "keep" / "recategorize": the finding stays, with A's location and claim,
  B's category and B's evidence, if B's evidence is verified (verify_evidence).
  A "recategorize" must name another category and its evidence must also meet
  the rules of the new category (category_rule_problems). Otherwise the
  effective decision is "drop_unverified" and the finding is removed. A
  "recategorize" to A's own category counts as "keep".
- "b_invalid": B's output is invalid after one retry. A's finding is kept
  unchanged (fail open), so a B failure never removes a finding unseen.
- "b_error": the request failed (client error or context limit). A's finding
  is kept unchanged, and the case status records the error.

The output is a run directory in the reviewer A format (run_record.py), so
evaluation reads it unchanged. cases/<id>/verdicts.json records, for every
finding of the source run, A's finding, B's answers, the parsed decision, the
resolution of B's evidence and the effective decision.
"""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from pathlib import Path
from typing import Any

from ... import __version__
from ...contract import Finding, check_finding, to_dict
from ..evidence import Documents, normalize, occurs, resolve_evidence, resolve_finding
from ..run_record import code_state, utc_now, write_json
from .client import ClientError, ModelClient, ModelConfig
from .reviewer_a import (EVIDENCE_KEYS, SECTIONS, ContextLimitError, ReviewerError,
                         _runtime_identity, _usage, call_records, check_context,
                         check_reviewer_path, estimate_tokens, findings_schema, load_split,
                         sha256_text, strip_fences, token_summary, truncation_reasons)

PROMPT_NAME = "reviewer_b.system.txt"
# Reviewer B prompt versions. A prompt file is never edited: a change is a new
# file and a new version; v1 stays the default.
PROMPT_VERSIONS = {"v1": PROMPT_NAME, "v2": "reviewer_b.v2.system.txt"}
DEFAULT_PROMPT_VERSION = "v1"
REVIEWER = "llm_b"
DECISIONS = ("keep", "drop", "recategorize")
CATEGORIES = ("contradiction", "infeasible", "unsupported")
EFFECTIVE = ("keep", "recategorize", "drop", "drop_unverified", "b_invalid", "b_error")
KEPT = ("keep", "recategorize", "b_invalid", "b_error")
# The answer's fields in output order, per prompt version. v2 puts the analysis
# before the decision: with response_format json_schema the server generates the
# fields in this order, so the model checks the evidence before it decides.
VERDICT_FIELDS = {"v1": ("decision", "category", "evidence", "reason"),
                  "v2": ("analysis", "category", "evidence", "decision")}
# Files of a source run that B reads. Nothing else of the source run is used.
SOURCE_CASE_FILES = ("status.json", "findings.json", "evidence.json")


class VerifierError(ReviewerError):
    """Reviewer B cannot run on the given input."""


def prompt_path(version: str = DEFAULT_PROMPT_VERSION) -> Path:
    if version not in PROMPT_VERSIONS:
        raise VerifierError(f"unknown reviewer B prompt version {version!r}; "
                            f"known: {', '.join(PROMPT_VERSIONS)}")
    return Path(str(resources.files(__package__) / "prompts" / PROMPT_VERSIONS[version]))


def load_prompt(version: str = DEFAULT_PROMPT_VERSION) -> str:
    return prompt_path(version).read_text("utf-8")


def text_field(version: str) -> str:
    """The free-text field of the answer: "reason" (v1) or "analysis" (v2)."""
    return "analysis" if "analysis" in VERDICT_FIELDS[version] else "reason"


# ---------------------------------------------------------------- source run

def load_source_run(source: Path) -> dict:
    """config.json and, per case, the findings, their evidence resolution and the
    status of a reviewer run. Refuses labels paths and annotator runs."""
    source = Path(source)
    check_reviewer_path(source)

    def read(path: Path) -> Any:
        try:
            return json.loads(path.read_text("utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VerifierError(f"cannot read {path}: {exc}") from exc

    config = read(source / "config.json")
    if config.get("reviewer") == "annotator":
        raise VerifierError(f"{source} is an annotator run, not a reviewer run")
    cases = {}
    for cid in config.get("cases") or []:
        d = source / "cases" / cid
        status, findings, evidence = (read(d / name) for name in SOURCE_CASE_FILES)
        f, e = findings.get("findings") or [], evidence.get("findings") or []
        if len(f) != len(e):
            raise VerifierError(f"{d}: findings.json and evidence.json differ in length")
        cases[cid] = {"status": status, "findings": f, "evidence": e,
                      "n_dropped": status.get("n_dropped", 0)}
    if not cases:
        raise VerifierError(f"{source}: the run has no cases")
    return {"dir": str(source), "config": config, "cases": cases}


# ---------------------------------------------------------------- request

def finding_block(finding: dict, resolution: dict | None) -> str:
    """The finding to check, with A's evidence check per item (decision B1)."""
    checks = (resolution or {}).get("evidence") or []
    evidence = []
    for i, e in enumerate(finding.get("evidence") or []):
        item = {k: e.get(k) for k in EVIDENCE_KEYS}
        if i < len(checks):
            r = checks[i]
            item["automatic_check"] = ("found at the cited place" if r.get("resolved")
                                       else f"not found at the cited place: {r.get('reason')}")
        evidence.append(item)
    shown = {"category": finding.get("category"), "location": finding.get("location"),
             "claim": finding.get("claim"), "evidence": evidence}
    return json.dumps(shown, indent=2, ensure_ascii=False)


def build_messages(system_prompt: str, item_text: str, spec_text: str, tara_text: str,
                   finding: dict, resolution: dict | None) -> list[dict]:
    """Documents first and the finding last, so every request of a case shares
    the same prefix."""
    bodies = (item_text, spec_text, tara_text)
    docs = "\n\n".join(f"=== {title} ({name}) ===\n{body.rstrip()}"
                       for (title, name), body in zip(SECTIONS, bodies))
    user = f"{docs}\n\n=== FINDING TO CHECK ===\n{finding_block(finding, resolution)}"
    return [{"role": "system", "content": system_prompt}, {"role": "user", "content": user}]


def verdict_schema(version: str = DEFAULT_PROMPT_VERSION) -> dict:
    evidence = findings_schema()["properties"]["findings"]["items"]["properties"]["evidence"]
    evidence = {**evidence, "minItems": 0}
    properties = {"decision": {"enum": list(DECISIONS)},
                  "category": {"enum": list(CATEGORIES)},
                  "evidence": evidence,
                  text_field(version): {"type": "string"}}
    fields = VERDICT_FIELDS[version]
    return {"type": "object", "additionalProperties": False, "required": list(fields),
            "properties": {k: properties[k] for k in fields}}


def request_params(config: ModelConfig, version: str = DEFAULT_PROMPT_VERSION) -> dict:
    params = config.sampling_params()
    if config.response_format == "json_schema":
        params["response_format"] = {"type": "json_schema", "json_schema": {
            "name": "tara_finding_verdict", "strict": True, "schema": verdict_schema(version)}}
    elif config.response_format == "json_object":
        params["response_format"] = {"type": "json_object"}
    return params


def retry_message(error: str, version: str = DEFAULT_PROMPT_VERSION) -> dict:
    shape = ", ".join(f'"{k}": ' + ("[...]" if k == "evidence" else "...")
                      for k in VERDICT_FIELDS[version])
    return {"role": "user", "content": (
        f"Your previous answer could not be used: {error}. Answer again with exactly one "
        f"JSON object {{{shape}}} "
        "that follows the format in the instructions, and no other text.")}


# ---------------------------------------------------------------- parsing

def parse_verdict(text: str | None, version: str = DEFAULT_PROMPT_VERSION
                  ) -> tuple[dict | None, str | None]:
    """(verdict, None) or (None, error)."""
    if text is None or not text.strip():
        return None, "empty output"
    try:
        data = json.loads(strip_fences(text))
    except json.JSONDecodeError as exc:
        return None, f"output is not valid JSON: {exc}"
    if not isinstance(data, dict):
        return None, "output must be a JSON object"
    if set(data) != set(VERDICT_FIELDS[version]):
        return None, f"output must have exactly the keys {sorted(VERDICT_FIELDS[version])}"
    if data["decision"] not in DECISIONS:
        return None, f"decision must be one of {list(DECISIONS)}"
    if data["category"] not in CATEGORIES:
        return None, f"category must be one of {list(CATEGORIES)}"
    text_key = text_field(version)
    if not isinstance(data[text_key], str) or not data[text_key].strip():
        return None, f"{text_key} must be a non-empty string"
    evidence = data["evidence"]
    if not isinstance(evidence, list):
        return None, "evidence must be a list"
    for j, e in enumerate(evidence):
        if not isinstance(e, dict) or set(e) != set(EVIDENCE_KEYS):
            return None, f"evidence #{j} must have exactly {list(EVIDENCE_KEYS)}"
        if not all(e[k] is None or isinstance(e[k], str) for k in EVIDENCE_KEYS):
            return None, f"evidence #{j} values must be strings or null"
    if data["decision"] != "drop" and not evidence:
        return None, f"a {data['decision']} needs evidence"
    if evidence:
        probe = {"category": data["category"],
                 "location": {"scenario_id": "x", "object_id": "x", "field": "x"},
                 "claim": "x", "evidence": evidence}
        problems = check_finding(Finding.from_dict(probe))
        if problems:
            return None, "; ".join(problems)
    return data, None


# ---------------------------------------------------------------- verification

def _found_elsewhere(item: dict, docs: Documents) -> bool:
    """A "quote" item whose quote occurs on token boundaries somewhere in its
    document: a slip in the cited path, not an invented quote."""
    quote = item.get("quote")
    if item.get("relation") != "quote" or not isinstance(quote, str) or not quote.strip():
        return False
    if item.get("document") not in ("tara", "item_definition", "functional_specification"):
        return False
    return occurs(normalize(quote), normalize(docs.text(item["document"])))


def verify_evidence(evidence: list[dict], docs: Documents) -> tuple[list[dict], list[bool], bool]:
    """(resolutions, verified per item, evidence verified) for B's evidence.

    An item is verified if evidence.py resolves it, or if it is a "quote" item
    whose quote occurs in its document although not at the cited path. The
    evidence is verified (decision B2) if at least one item resolves and
    every item is verified."""
    resolutions, ok = [], []
    for e in evidence:
        r = resolve_evidence(Finding.from_dict({
            "category": "unsupported",
            "location": {"scenario_id": "x", "object_id": "x", "field": "x"},
            "claim": "x", "evidence": [e]}).evidence[0], docs)
        r["found_elsewhere"] = not r["resolved"] and _found_elsewhere(e, docs)
        resolutions.append(r)
        ok.append(r["resolved"] or r["found_elsewhere"])
    verified = bool(evidence) and any(r["resolved"] for r in resolutions) and all(ok)
    return resolutions, ok, verified


def category_rule_problems(category: str, evidence: list[dict], ok: list[bool]) -> list[str]:
    """The evidence rules of a category (prompt v2), on the verified items:
    contradiction quotes two places; infeasible quotes excluding text of the item
    definition or the specification; unsupported first quotes the TARA."""
    items = [e for e, good in zip(evidence, ok) if good]
    if category == "contradiction":
        places = {(e.get("document"), e.get("object_id"), e.get("field"), e.get("quote"))
                  for e in items}
        if len(places) < 2:
            return ["contradiction evidence must quote both sides"]
    elif category == "infeasible":
        if not any(e.get("relation") == "quote"
                   and e.get("document") in ("item_definition", "functional_specification")
                   for e in items):
            return ["infeasible evidence must quote the excluding text of the item "
                    "definition or the functional specification"]
    elif category == "unsupported":
        first = evidence[0] if evidence else {}
        if not (first.get("document") == "tara" and first.get("relation") == "quote"
                and ok and ok[0]):
            return ["unsupported evidence must first quote the TARA's assertion"]
    return []


def effective_decision(finding: dict, verdict: dict | None, docs: Documents
                       ) -> tuple[str, dict | None, list[dict], list[str]]:
    """(effective decision, output finding or None, B evidence resolutions, problems)."""
    if verdict is None:
        return "b_invalid", finding, [], []
    decision = verdict["decision"]
    if decision == "recategorize" and verdict["category"] == finding.get("category"):
        decision = "keep"
    if decision == "drop":
        resolutions = verify_evidence(verdict["evidence"], docs)[0] if verdict["evidence"] \
            else []
        return "drop", None, resolutions, []
    category = verdict["category"] if decision == "recategorize" else finding.get("category")
    resolutions, ok, verified = verify_evidence(verdict["evidence"], docs)
    problems = [] if verified else ["B's evidence is not verified"]
    if decision == "recategorize":
        problems += category_rule_problems(category, verdict["evidence"], ok)
    if problems:
        return "drop_unverified", None, resolutions, problems
    out = {"category": category, "location": finding.get("location"),
           "claim": finding.get("claim"), "evidence": verdict["evidence"]}
    return decision, to_dict(Finding.from_dict(out)), resolutions, []


# ---------------------------------------------------------------- run

def verify_finding(*, case_id: str, index: int, finding: dict, resolution: dict | None,
                   tara_text: str, item_text: str, spec_text: str, system_prompt: str,
                   config: ModelConfig, client: ModelClient,
                   prompt_version: str = DEFAULT_PROMPT_VERSION) -> dict:
    """One B check: request, retry once if invalid, parse, decide. Returns the
    verdict record (see the module docstring)."""
    messages = build_messages(system_prompt, item_text, spec_text, tara_text, finding,
                              resolution)
    params = request_params(config, prompt_version)
    key = f"{case_id}#{index}"
    requests, responses = [], []
    verdict, error, client_error = None, "not requested", None
    try:
        check_context(messages, config)
        for attempt in range(2):
            requests.append({"messages": messages, "params": params})
            completion = client.complete(messages, case_id=key, **params)
            responses.append(completion.to_dict())
            verdict, error = parse_verdict(completion.content, prompt_version)
            if verdict is not None or attempt == 1:
                break
            messages = messages + [{"role": "assistant", "content": completion.content or ""},
                                   retry_message(error, prompt_version)]
    except (ContextLimitError, ClientError) as exc:
        client_error = f"{type(exc).__name__}: {exc}"
    docs = Documents.from_texts(tara_text, item_text, spec_text)
    if client_error:
        effective, out, resolutions, problems = "b_error", finding, [], []
    else:
        effective, out, resolutions, problems = effective_decision(finding, verdict, docs)
    calls = call_records(requests, responses)
    return {"index": index, "source_finding": finding, "source_resolution": resolution,
            "verdict": verdict, "parse_error": None if verdict is not None else error,
            "client_error": client_error, "b_evidence": resolutions, "problems": problems,
            "effective": effective, "finding": out, "retried": len(requests) > 1,
            "requests": requests, "responses": responses, "calls": calls,
            **_usage(responses)}


def run_verify(*, source: Path, split_dir: Path, config: ModelConfig, config_raw: dict,
               config_path: Path, client: ModelClient, run_dir: Path, resume: bool = False,
               overrides: dict | None = None, runtime: dict | None = None, log=None,
               prompt_version: str = DEFAULT_PROMPT_VERSION) -> dict:
    """Check every finding of the source run into run_dir with a reviewer B prompt
    version (PROMPT_VERSIONS). Return summary.json."""
    system_prompt = load_prompt(prompt_version)
    prompt_name = PROMPT_VERSIONS[prompt_version]
    src = load_source_run(source)
    try:
        inputs = load_split(split_dir, case_ids=list(src["cases"]))
    except ReviewerError as exc:
        raise VerifierError(str(exc)) from exc
    hashes = src["config"].get("input_hashes") or {}
    for key, digest in inputs.hashes.items():
        if key.endswith("tara.json") and hashes.get(key) != digest:
            raise VerifierError(f"{split_dir}: {key} differs from the input the source run "
                                "reviewed")
    config_bytes = Path(config_path).read_bytes()
    record = {
        "run_id": run_dir.name,
        "reviewer": REVIEWER,
        "package_version": __version__,
        "source_run": {"run_id": src["config"].get("run_id"),
                       "reviewer": src["config"].get("reviewer"),
                       "prompt": src["config"].get("prompt"),
                       "postfilter": src["config"].get("postfilter"),
                       "dir": str(source)},
        "model_config": config_raw,
        "model_config_resolved": config.to_dict(),
        "model_config_overrides": overrides or {},
        "model_config_path": str(config_path),
        "model_config_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "prompt": {"path": f"prompt/{prompt_name}", "source": str(prompt_path(prompt_version)),
                   "sha256": sha256_text(system_prompt), "version": prompt_version},
        "dataset": {"split_dir": str(inputs.split_dir), "split": inputs.split_dir.name,
                    "tara_file": None},
        "input_hashes": inputs.hashes,
        "cases": list(src["cases"]),
        "code": code_state(),
        "runtime": runtime,
    }
    if config.backend == "fake":
        record["fake_responses_sha256"] = hashlib.sha256(
            Path(config.responses_file).read_bytes()).hexdigest()
    config_file = run_dir / "config.json"
    if config_file.exists():
        if not resume:
            raise VerifierError(f"{run_dir} already exists; pass --resume or another --run-id")
        old = json.loads(config_file.read_text("utf-8"))
        for key in ("model_config_sha256", "prompt", "input_hashes"):
            if old.get(key) != record[key]:
                raise VerifierError(f"cannot resume {run_dir}: {key} differs from the "
                                    "recorded run")
        if (old.get("source_run") or {}).get("run_id") != record["source_run"]["run_id"]:
            raise VerifierError(f"cannot resume {run_dir}: the source run differs")
        if _runtime_identity(old.get("runtime")) != _runtime_identity(runtime):
            raise VerifierError(f"cannot resume {run_dir}: the model file or llama.cpp image "
                                "differs from the recorded run")
        record["started_at"] = old["started_at"]
        record["resumed_at"] = old.get("resumed_at", []) + [utc_now()]
        record["runtime"] = old.get("runtime")
        record["runtime_resumed"] = old.get("runtime_resumed", []) + [runtime]
    else:
        record["started_at"] = utc_now()
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "prompt").mkdir(exist_ok=True)
    (run_dir / "prompt" / prompt_name).write_text(system_prompt, "utf-8")
    write_json(config_file, record)

    for cid, case in src["cases"].items():
        case_dir = run_dir / "cases" / cid
        status_file = case_dir / "status.json"
        if resume and status_file.exists() and \
                json.loads(status_file.read_text("utf-8")).get("complete"):
            continue
        status = verify_case(cid, case, inputs, system_prompt, config, client, case_dir,
                             prompt_version)
        if log:
            log(f"{cid}: " + ", ".join(f"{k} {v}" for k, v in status["decisions"].items() if v))

    record["finished_at"] = utc_now()
    write_json(config_file, record)
    summary = summarize(run_dir, list(src["cases"]), record["source_run"]["run_id"])
    write_json(run_dir / "summary.json", summary)
    return summary


def verify_case(cid: str, case: dict, inputs, system_prompt: str, config: ModelConfig,
                client: ModelClient, case_dir: Path,
                prompt_version: str = DEFAULT_PROMPT_VERSION) -> dict:
    case_dir.mkdir(parents=True, exist_ok=True)
    ctx = inputs.contexts[cid]
    tara_text = inputs.cases[cid]
    verdicts = [verify_finding(case_id=cid, index=i, finding=f, resolution=r,
                               tara_text=tara_text, item_text=ctx.item_text,
                               spec_text=ctx.spec_text, system_prompt=system_prompt,
                               config=config, client=client, prompt_version=prompt_version)
                for i, (f, r) in enumerate(zip(case["findings"], case["evidence"]))]
    kept = [v["finding"] for v in verdicts if v["effective"] in KEPT]
    docs = Documents.from_texts(tara_text, ctx.item_text, ctx.spec_text)
    source_status = case["status"]
    errors = [v["client_error"] for v in verdicts if v["client_error"]]
    calls = [c for v in verdicts for c in v["calls"]]
    status = {
        "case_id": cid,
        # B never changes whether A's output for the case was valid.
        "status": "error" if errors else source_status.get("status", "ok"),
        "error": errors[0] if errors else source_status.get("error"),
        "source_status": source_status.get("status"),
        "retried": any(v["retried"] for v in verdicts),
        "model_calls": len(calls),
        "estimated_input_tokens": sum(c["estimated_input_tokens"] for c in calls),
        **_usage([r for v in verdicts for r in v["responses"]]),
        "calls": calls,
        "n_findings": len(kept),
        "n_source_findings": len(verdicts),
        "n_dropped": case["n_dropped"],
        "decisions": {k: sum(1 for v in verdicts if v["effective"] == k) for k in EFFECTIVE},
        "complete": True,
    }
    reasons = truncation_reasons(calls, config.context_tokens) if calls else []
    status["suspected_truncation"] = bool(reasons)
    status["truncation_reasons"] = reasons
    write_json(case_dir / "request.json", {
        "case_id": cid, "requests": [{"index": v["index"], "requests": v["requests"]}
                                     for v in verdicts]})
    write_json(case_dir / "response.json", {
        "case_id": cid, "responses": [{"index": v["index"], "responses": v["responses"]}
                                      for v in verdicts]})
    write_json(case_dir / "verdicts.json", {
        "case_id": cid, "verdicts": [{k: v[k] for k in v if k not in ("requests", "responses")}
                                     for v in verdicts]})
    write_json(case_dir / "findings.json", {"case_id": cid, "findings": kept, "dropped": [],
                                            "invalid_output": None})
    write_json(case_dir / "evidence.json", {
        "case_id": cid,
        "findings": [resolve_finding(Finding.from_dict(f), docs) for f in kept]})
    write_json(case_dir / "status.json", status)
    return status


def summarize(run_dir: Path, case_ids: list[str], source_run_id: str | None) -> dict:
    statuses = [json.loads((run_dir / "cases" / cid / "status.json").read_text("utf-8"))
                for cid in case_ids]
    decisions = {k: sum(s["decisions"][k] for s in statuses) for k in EFFECTIVE}
    counts = {k: sum(1 for s in statuses if s["status"] == k)
              for k in ("ok", "invalid_output", "error")}
    return {"run_id": run_dir.name, "source_run_id": source_run_id, "cases": len(case_ids),
            "status_counts": counts,
            "source_findings": sum(s["n_source_findings"] for s in statuses),
            "findings": sum(s["n_findings"] for s in statuses),
            "decisions": decisions,
            "model_calls": sum(s["model_calls"] for s in statuses),
            "latency_s": round(sum(s["latency_s"] for s in statuses), 3),
            "suspected_truncation_cases": [s["case_id"] for s in statuses
                                           if s.get("suspected_truncation")],
            "tokens": token_summary(statuses)}
