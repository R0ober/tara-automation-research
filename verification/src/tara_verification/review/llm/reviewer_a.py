"""LLM reviewer A: one request per case, parse, retry once, record everything.

The reviewer reads only one split directory (context/ and cases/, see
review/layout.py) or, for the clean baseline, the split context plus one TARA
file. It never reads labels,
manifests or evaluation code.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any

from ... import __version__
from ...contract import Finding, check_finding, to_dict
from ..evidence import Documents, resolve_finding
from ..layout import ITEM_FILE, SPEC_FILE, TARA_FILE, case_id_of, context_dir
from ..layout import case_ids as split_case_ids
from ..run_record import code_state, utc_now, write_json
from .client import ClientError, Completion, ModelClient, ModelConfig

PROMPT_NAME = "reviewer_a.system.txt"
# Reviewer A prompt versions. A prompt file is never edited: a change is a new
# file and a new version (CLAUDE.md, ADR 0002); v1 stays the default.
PROMPT_VERSIONS = {"v1": PROMPT_NAME, "v2": "reviewer_a.v2.system.txt"}
DEFAULT_PROMPT_VERSION = "v1"
CHARS_PER_TOKEN = 3.5
# A server prompt count below this share of the local estimate suggests that the
# server dropped part of the input.
TRUNCATION_RATIO = 0.8
SECTIONS = (
    ("ITEM DEFINITION", "item_definition"),
    ("FUNCTIONAL SPECIFICATION", "functional_specification"),
    ("TARA UNDER REVIEW", "tara"),
)
FINDING_KEYS = {"category", "location", "claim", "evidence"}
LOCATION_KEYS = ("scenario_id", "object_id", "field")
EVIDENCE_KEYS = ("document", "object_id", "field", "quote", "relation")
STATUSES = ("ok", "invalid_output", "error")
FENCE_RE = re.compile(r"^```[A-Za-z0-9_-]*[ \t]*\n?(.*?)\n?```$", re.DOTALL)


class ReviewerError(Exception):
    """The reviewer cannot run on the given input."""


class ContextLimitError(ReviewerError):
    """The request would exceed the configured context size."""


# ---------------------------------------------------------------- input

def check_reviewer_path(path: Path) -> None:
    """Refuse any path that could expose ground truth (hard constraint 1)."""
    resolved = Path(path).resolve()
    if any(part.lower() == "labels" for part in resolved.parts):
        raise ReviewerError(f"{path}: the reviewer must not read a labels path")
    if resolved.is_dir() and (resolved / "manifest.json").exists():
        raise ReviewerError(f"{path}: directory has a manifest.json; pass the split directory "
                            f"(for example <dataset>/dev), not the dataset root")


@dataclass(frozen=True)
class CaseContext:
    item_text: str
    spec_text: str


@dataclass(frozen=True)
class SplitInputs:
    split_dir: Path
    cases: dict[str, str]  # case_id -> TARA text
    contexts: dict[str, CaseContext]  # case_id -> its item definition and specification
    hashes: dict[str, str]  # file, relative to the split -> SHA-256 of its bytes
    tara_file: Path | None = None


def load_split(split_dir: Path, *, tara_file: Path | None = None,
               case_ids: list[str] | None = None) -> SplitInputs:
    """Read the cases of one split and their context (review/layout.py), or the
    split context plus tara_file."""
    split_dir = Path(split_dir)
    wanted = case_ids
    check_reviewer_path(split_dir)
    if tara_file is not None:
        check_reviewer_path(tara_file)
        check_reviewer_path(Path(tara_file).parent)
    hashes: dict[str, str] = {}

    def read(path: Path, key: str) -> str:
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ReviewerError(f"cannot read {path}: {exc}") from exc
        hashes[key] = hashlib.sha256(data).hexdigest()
        return data.decode("utf-8")

    loaded: dict[Path, CaseContext] = {}

    def context(case_id: str | None) -> CaseContext:
        d = context_dir(split_dir, case_id)
        if d not in loaded:
            rel = d.relative_to(split_dir).as_posix()
            loaded[d] = CaseContext(read(d / ITEM_FILE, f"{rel}/{ITEM_FILE}"),
                                    read(d / SPEC_FILE, f"{rel}/{SPEC_FILE}"))
        return loaded[d]

    cases: dict[str, str] = {}
    contexts: dict[str, CaseContext] = {}
    if tara_file is not None:
        ctx = context(None)
        text = read(Path(tara_file), f"tara_file:{Path(tara_file).name}")
        cases[case_id_of(text)] = text
        contexts[case_id_of(text)] = ctx
    else:
        if not (split_dir / "cases").is_dir():
            raise ReviewerError(f"{split_dir} has no cases/ directory")
        ids = split_case_ids(split_dir)
        if wanted:
            missing = sorted(set(wanted) - set(ids))
            if missing:
                raise ReviewerError(f"unknown case IDs: {missing}")
            ids = list(wanted)
        for cid in ids:
            cases[cid] = read(split_dir / "cases" / cid / TARA_FILE,
                              f"cases/{cid}/{TARA_FILE}")
            contexts[cid] = context(cid)
    if not cases:
        raise ReviewerError(f"no cases found in {split_dir}")
    return SplitInputs(split_dir, cases, contexts, hashes,
                       Path(tara_file) if tara_file else None)


# ---------------------------------------------------------------- request

def prompt_path(version: str = DEFAULT_PROMPT_VERSION) -> Path:
    if version not in PROMPT_VERSIONS:
        raise ReviewerError(f"unknown prompt version {version!r}; "
                            f"known: {', '.join(PROMPT_VERSIONS)}")
    return Path(str(resources.files(__package__) / "prompts" / PROMPT_VERSIONS[version]))


def load_prompt(version: str = DEFAULT_PROMPT_VERSION) -> str:
    return prompt_path(version).read_text("utf-8")


def build_messages(system_prompt: str, item_text: str, spec_text: str,
                   tara_text: str) -> list[dict]:
    bodies = (item_text, spec_text, tara_text)
    user = "\n\n".join(f"=== {title} ({name}) ===\n{body.rstrip()}"
                       for (title, name), body in zip(SECTIONS, bodies))
    return [{"role": "system", "content": system_prompt}, {"role": "user", "content": user}]


def estimate_tokens(messages: list[dict]) -> int:
    return math.ceil(sum(len(m["content"]) for m in messages) / CHARS_PER_TOKEN)


def check_context(messages: list[dict], config: ModelConfig) -> int:
    """Return the estimated input tokens; raise if input plus the reserved
    output (max_tokens) exceed context_tokens. Documents are never truncated."""
    estimate = estimate_tokens(messages)
    needed = estimate + (config.max_tokens or 0)
    if needed > config.context_tokens:
        raise ContextLimitError(
            f"estimated {estimate} input tokens + {config.max_tokens or 0} max_tokens = "
            f"{needed} > context_tokens {config.context_tokens}; documents are not truncated")
    return estimate


def findings_schema() -> dict:
    """Self-contained JSON Schema of {"findings": [finding]}, built from the contract
    schema files by inlining their $refs."""
    pkg = resources.files("tara_verification.contract")
    finding = json.loads((pkg / "finding.schema.json").read_text("utf-8"))
    label = json.loads((pkg / "label.schema.json").read_text("utf-8"))
    defs = label["$defs"]

    def inline(node: Any) -> Any:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if ref is not None:
                name = ref.rsplit("/", 1)[-1]
                return inline(defs[name])
            return {k: inline(v) for k, v in node.items()
                    if k not in ("$schema", "$id", "title", "description")}
        if isinstance(node, list):
            return [inline(v) for v in node]
        return node

    item = inline(finding)
    item["properties"]["evidence"]["minItems"] = 1
    return {"type": "object", "additionalProperties": False, "required": ["findings"],
            "properties": {"findings": {"type": "array", "items": item}}}


def request_params(config: ModelConfig) -> dict:
    params = config.sampling_params()
    if config.response_format == "json_schema":
        params["response_format"] = {"type": "json_schema", "json_schema": {
            "name": "tara_review_findings", "strict": True, "schema": findings_schema()}}
    elif config.response_format == "json_object":
        params["response_format"] = {"type": "json_object"}
    return params


# ---------------------------------------------------------------- parsing

@dataclass
class ParseResult:
    findings: list[dict] = field(default_factory=list)
    dropped: list[dict] = field(default_factory=list)  # {"index", "item", "problems"}
    error: str | None = None  # set when the whole output is invalid

    @property
    def valid(self) -> bool:
        return self.error is None


def strip_fences(text: str) -> str:
    text = text.strip()
    m = FENCE_RE.match(text)
    return m.group(1).strip() if m else text


def parse_output(text: str | None) -> ParseResult:
    """Parse model text into findings. The output is invalid if it is not a JSON
    object with a findings list, or if the list is non-empty and no item is valid.
    Invalid items next to valid ones are dropped and recorded."""
    if text is None or not text.strip():
        return ParseResult(error="empty output")
    try:
        data = json.loads(strip_fences(text))
    except json.JSONDecodeError as exc:
        return ParseResult(error=f"output is not valid JSON: {exc}")
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        return ParseResult(error='output must be a JSON object {"findings": [...]}')
    extra = sorted(set(data) - {"findings"})
    result = ParseResult()
    for i, item in enumerate(data["findings"]):
        problems = check_finding_dict(item)
        if problems:
            result.dropped.append({"index": i, "item": item, "problems": problems})
        else:
            result.findings.append(to_dict(Finding.from_dict(item)))
    if data["findings"] and not result.findings:
        result.error = "no valid finding: " + "; ".join(
            f"#{d['index']}: {', '.join(d['problems'])}" for d in result.dropped)
    elif extra:
        result.dropped.append({"index": None, "item": {k: data[k] for k in extra},
                               "problems": [f"unexpected top-level keys {extra}"]})
    return result


def check_finding_dict(item: Any) -> list[str]:
    """Structural checks of one finding (schema shape plus at least one evidence),
    then the contract's check_finding for enumerated values."""
    if not isinstance(item, dict):
        return ["finding is not an object"]
    problems = []
    missing, extra = FINDING_KEYS - set(item), set(item) - FINDING_KEYS
    if missing:
        problems.append(f"missing keys {sorted(missing)}")
    if extra:
        problems.append(f"unexpected keys {sorted(extra)}")
    loc = item.get("location")
    if not isinstance(loc, dict) or set(loc) != set(LOCATION_KEYS):
        problems.append(f"location must have exactly {list(LOCATION_KEYS)}")
    elif not all(isinstance(loc[k], str) and loc[k].strip() for k in LOCATION_KEYS):
        problems.append("location values must be non-empty strings")
    if not isinstance(item.get("claim"), str) or not item.get("claim", "").strip():
        problems.append("claim must be a non-empty string")
    if not isinstance(item.get("category"), str):
        problems.append("category must be a string")
    evidence = item.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        problems.append("evidence must be a non-empty list")
    else:
        for j, e in enumerate(evidence):
            if not isinstance(e, dict) or set(e) != set(EVIDENCE_KEYS):
                problems.append(f"evidence #{j} must have exactly {list(EVIDENCE_KEYS)}")
            elif not all(e[k] is None or isinstance(e[k], str) for k in EVIDENCE_KEYS):
                problems.append(f"evidence #{j} values must be strings or null")
    if problems:
        return problems
    return check_finding(Finding.from_dict(item))


def retry_message(error: str) -> dict:
    return {"role": "user", "content": (
        f"Your previous answer could not be used: {error}. Answer again with exactly one "
        'JSON object of the form {"findings": [...]} that follows the format in the '
        "instructions, and no other text.")}


# ---------------------------------------------------------------- runtime

# What the job that serves the model must record (written by the Minerva job).
RUNTIME_KEYS = {
    "model": ("file", "repo", "revision", "sha256"),
    "llama_image": ("file", "source", "sha256"),
    "gpu": (),          # e.g. {"name": ..., "memory_total": ...} or the nvidia-smi CSV text
    "server_args": (),  # llama-server argument list
}
# Fields that must not change when a run is resumed by another job.
RUNTIME_IDENTITY = (("model", "sha256"), ("llama_image", "sha256"))


def load_runtime_info(path: Path) -> dict:
    """Read the run environment JSON (model file, image, GPU, server arguments)."""
    try:
        data = json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReviewerError(f"cannot read runtime info {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ReviewerError(f"{path}: runtime info must be a JSON object")
    problems = []
    for key, subkeys in RUNTIME_KEYS.items():
        value = data.get(key)
        if value in (None, "", [], {}):
            problems.append(f"missing {key!r}")
            continue
        for sub in subkeys:
            if not isinstance(value, dict) or not value.get(sub):
                problems.append(f"missing {key}.{sub}")
    if problems:
        raise ReviewerError(f"{path}: incomplete runtime info: {', '.join(problems)}")
    return data


def _runtime_identity(runtime: dict | None) -> dict | None:
    if not runtime:
        return None
    return {f"{a}.{b}": (runtime.get(a) or {}).get(b) for a, b in RUNTIME_IDENTITY}


# ---------------------------------------------------------------- run

def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def default_run_id(config_bytes: bytes) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{hashlib.sha256(config_bytes).hexdigest()[:6]}"


def review_case(case_id: str, tara_text: str, inputs: SplitInputs, system_prompt: str,
                config: ModelConfig, client: ModelClient, case_dir: Path, *,
                retry_invalid: bool = True) -> dict:
    """Review one case, write its five record files, return its status.

    An invalid output is asked for once more unless retry_invalid is false."""
    case_dir.mkdir(parents=True, exist_ok=True)
    ctx = inputs.contexts[case_id]
    messages = build_messages(system_prompt, ctx.item_text, ctx.spec_text, tara_text)
    params = request_params(config)
    requests: list[dict] = []
    responses: list[dict] = []
    status: dict[str, Any] = {"case_id": case_id, "status": "error", "error": None,
                              "retried": False, "model_calls": 0,
                              "estimated_input_tokens": estimate_tokens(messages)}
    parsed = ParseResult(error="not requested")
    try:
        check_context(messages, config)
        attempts = 2 if retry_invalid else 1
        for attempt in range(attempts):
            requests.append({"messages": messages, "params": params})
            completion = client.complete(messages, case_id=case_id, **params)
            responses.append(completion.to_dict())
            status["model_calls"] += 1
            parsed = parse_output(completion.content)
            if parsed.valid or attempt == attempts - 1:
                break
            status["retried"] = True
            messages = messages + [{"role": "assistant", "content": completion.content or ""},
                                   retry_message(parsed.error)]
        status["status"] = "ok" if parsed.valid else "invalid_output"
        if not parsed.valid:
            status["error"] = parsed.error
    except (ContextLimitError, ClientError) as exc:
        status["error"] = f"{type(exc).__name__}: {exc}"
    findings = parsed.findings if parsed.valid else []
    status.update(_usage(responses))
    status["calls"] = call_records(requests, responses)
    reasons = truncation_reasons(status["calls"], config.context_tokens)
    status["suspected_truncation"] = bool(reasons)
    status["truncation_reasons"] = reasons
    status["n_findings"] = len(findings)
    status["n_dropped"] = len([d for d in parsed.dropped if d["index"] is not None])

    write_json(case_dir / "request.json", {"case_id": case_id, "requests": requests})
    write_json(case_dir / "response.json", {"case_id": case_id, "responses": responses})
    write_json(case_dir / "findings.json", {
        "case_id": case_id, "findings": findings,
        "dropped": parsed.dropped if parsed.valid else [],
        "invalid_output": None if parsed.valid or not responses else parsed.error})
    docs = Documents.from_texts(tara_text, ctx.item_text, ctx.spec_text)
    write_json(case_dir / "evidence.json", {
        "case_id": case_id,
        "findings": [resolve_finding(Finding.from_dict(f), docs) for f in findings]})
    write_json(case_dir / "status.json", status)
    return status


def _usage(responses: list[dict]) -> dict:
    prompt = completion = 0
    estimated = False
    for r in responses:
        u = r.get("usage") or {}
        prompt += u.get("prompt_tokens") or 0
        completion += u.get("completion_tokens") or 0
        estimated = estimated or bool(u.get("estimated"))
    return {"usage": {"prompt_tokens": prompt, "completion_tokens": completion,
                      "estimated": estimated},
            "latency_s": round(sum(r.get("latency_s") or 0.0 for r in responses), 3),
            "response_format_fallback": any(r.get("response_format_fallback")
                                            for r in responses)}


def call_records(requests: list[dict], responses: list[dict]) -> list[dict]:
    """Per model call: server token counts next to the local estimate.

    prompt_tokens and completion_tokens are None when the response has no usage;
    usage_estimated is true when the counts come from the fake backend."""
    calls = []
    for req, resp in zip(requests, responses):
        usage = resp.get("usage") or {}
        try:
            finish_reason = resp["raw"]["choices"][0].get("finish_reason")
        except (KeyError, IndexError, TypeError, AttributeError):
            finish_reason = None
        calls.append({"estimated_input_tokens": estimate_tokens(req["messages"]),
                      "prompt_tokens": usage.get("prompt_tokens"),
                      "completion_tokens": usage.get("completion_tokens"),
                      "usage_estimated": bool(usage.get("estimated")),
                      "finish_reason": finish_reason,
                      "latency_s": round(resp.get("latency_s") or 0.0, 3)})
    return calls


def truncation_reasons(calls: list[dict], context_tokens: int) -> list[str]:
    """Signs that a call's input or output was cut off.

    The last call is suspect if its output stopped at the token limit
    (finish_reason "length"); an earlier call cut off that way was retried.
    Any call is suspect if the server counted fewer than TRUNCATION_RATIO of
    the estimated input tokens, or if prompt plus completion tokens reached
    the context size. Estimated (fake) token counts are not checked;
    finish_reason always is."""
    reasons = []
    for i, c in enumerate(calls, 1):
        if c.get("finish_reason") == "length" and i == len(calls):
            reasons.append(f"call {i}: finish_reason length, the output stopped at max_tokens")
        prompt, completion = c["prompt_tokens"], c["completion_tokens"]
        if c["usage_estimated"] or prompt is None:
            continue
        floor = TRUNCATION_RATIO * c["estimated_input_tokens"]
        if prompt < floor:
            reasons.append(f"call {i}: prompt_tokens {prompt} < {TRUNCATION_RATIO:.0%} of "
                           f"estimated {c['estimated_input_tokens']}")
        total = prompt + (completion or 0)
        if total >= context_tokens:
            reasons.append(f"call {i}: prompt_tokens + completion_tokens = {total} >= "
                           f"context_tokens {context_tokens}")
    return reasons


def run_review(*, inputs: SplitInputs, config: ModelConfig, config_raw: dict,
               config_path: Path, client: ModelClient, run_dir: Path,
               resume: bool = False, overrides: dict | None = None,
               runtime: dict | None = None, log=None, prompt_file: Path | None = None,
               retry_invalid: bool = True, reviewer: str = "llm_a",
               prompt_version: str = DEFAULT_PROMPT_VERSION) -> dict:
    """Review every case of inputs into run_dir. Return summary.json.

    prompt_file replaces the reviewer A system prompt, retry_invalid=False
    keeps the first answer even when it is invalid, and reviewer names the
    run in config.json. The cross-check annotators use all three.
    prompt_version selects a reviewer A prompt (PROMPT_VERSIONS); it is
    ignored when prompt_file is given and is then recorded as null.

    overrides records run-time config overrides (for example base_url) as
    {field: {"value", "source"}}; model_config_resolved already includes them.
    runtime is the serving environment (see load_runtime_info), or None."""
    version = None if prompt_file is not None else prompt_version
    source = Path(prompt_file) if prompt_file is not None else prompt_path(prompt_version)
    system_prompt = source.read_text("utf-8")
    prompt_name = source.name
    prompt_sha = sha256_text(system_prompt)
    config_bytes = Path(config_path).read_bytes()
    record = {
        "run_id": run_dir.name,
        "reviewer": reviewer,
        "package_version": __version__,
        "model_config": config_raw,
        "model_config_resolved": config.to_dict(),
        "model_config_overrides": overrides or {},
        "model_config_path": str(config_path),
        "model_config_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "prompt": {"path": f"prompt/{prompt_name}", "source": str(source),
                   "sha256": prompt_sha, "version": version},
        "retry_invalid": retry_invalid,
        "dataset": {"split_dir": str(inputs.split_dir), "split": inputs.split_dir.name,
                    "tara_file": str(inputs.tara_file) if inputs.tara_file else None},
        "input_hashes": inputs.hashes,
        "cases": list(inputs.cases),
        "code": code_state(),
        "runtime": runtime,
    }
    if config.backend == "fake":
        record["fake_responses_sha256"] = hashlib.sha256(
            Path(config.responses_file).read_bytes()).hexdigest()

    config_file = run_dir / "config.json"
    if config_file.exists():
        if not resume:
            raise ReviewerError(f"{run_dir} already exists; pass --resume or another --run-id")
        old = json.loads(config_file.read_text("utf-8"))
        # Runs recorded before retry_invalid existed always retried.
        old.setdefault("retry_invalid", True)
        # Runs recorded before prompt versions existed used the default prompt.
        if isinstance(old.get("prompt"), dict) and "version" not in old["prompt"]:
            old["prompt"]["version"] = DEFAULT_PROMPT_VERSION if prompt_file is None else None
        for key in ("model_config_sha256", "prompt", "input_hashes", "retry_invalid"):
            if old.get(key) != record[key]:
                raise ReviewerError(f"cannot resume {run_dir}: {key} differs from the "
                                    f"recorded run")
        if _runtime_identity(old.get("runtime")) != _runtime_identity(runtime):
            raise ReviewerError(f"cannot resume {run_dir}: the model file or llama.cpp image "
                                f"differs from the recorded run")
        record["started_at"] = old["started_at"]
        record["resumed_at"] = old.get("resumed_at", []) + [utc_now()]
        # The first job's environment stays in runtime; later jobs are appended.
        record["runtime"] = old.get("runtime")
        record["runtime_resumed"] = old.get("runtime_resumed", []) + [runtime]
    else:
        record["started_at"] = utc_now()
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "prompt").mkdir(exist_ok=True)
    (run_dir / "prompt" / prompt_name).write_text(system_prompt, "utf-8")
    write_json(config_file, record)

    for case_id, tara_text in inputs.cases.items():
        case_dir = run_dir / "cases" / case_id
        status_file = case_dir / "status.json"
        if resume and status_file.exists():
            # Without retry_invalid an invalid answer is final: a resume asks
            # again only after a failed request.
            kept = ("ok",) if retry_invalid else ("ok", "invalid_output")
            old_status = json.loads(status_file.read_text("utf-8")).get("status")
            if old_status in kept:
                if log:
                    log(f"{case_id}: {old_status} (kept)")
                continue
        if case_dir.exists():
            shutil.rmtree(case_dir)
        status = review_case(case_id, tara_text, inputs, system_prompt, config, client,
                             case_dir, retry_invalid=retry_invalid)
        if log:
            log(f"{case_id}: {status['status']}, {status['n_findings']} findings"
                + (f", {status['error']}" if status["error"] else ""))

    record["finished_at"] = utc_now()
    write_json(config_file, record)
    summary = summarize(run_dir, list(inputs.cases))
    write_json(run_dir / "summary.json", summary)
    return summary


def summarize(run_dir: Path, case_ids: list[str]) -> dict:
    counts = dict.fromkeys(STATUSES, 0)
    findings = dropped = retried = calls = 0
    statuses, truncated = [], []
    for cid in case_ids:
        s = json.loads((run_dir / "cases" / cid / "status.json").read_text("utf-8"))
        statuses.append(s)
        counts[s["status"]] += 1
        findings += s["n_findings"]
        dropped += s["n_dropped"]
        retried += int(s["retried"])
        calls += s["model_calls"]
        if s.get("suspected_truncation"):
            truncated.append(cid)
    return {"run_id": run_dir.name, "cases": len(case_ids), "status_counts": counts,
            "findings": findings, "dropped_findings": dropped, "retried_cases": retried,
            "model_calls": calls, "suspected_truncation_cases": truncated,
            "tokens": token_summary(statuses)}


def token_summary(statuses: list[dict]) -> dict:
    """Server token counts summed over all model calls, next to the local estimate.

    Only calls with a usage record count; calls_without_usage says how many had
    none. server_counted is false if any count is an estimate (fake backend)."""
    calls = [c for s in statuses for c in s.get("calls", [])]
    counted = [c for c in calls if c["prompt_tokens"] is not None]
    prompt = sum(c["prompt_tokens"] for c in counted)
    completion = sum(c["completion_tokens"] or 0 for c in counted)
    estimate = sum(c["estimated_input_tokens"] for c in counted)
    cases = [s for s in statuses if any(c["prompt_tokens"] is not None
                                        for c in s.get("calls", []))]
    return {
        "calls_with_usage": len(counted),
        "calls_without_usage": len(calls) - len(counted),
        "server_counted": bool(counted) and not any(c["usage_estimated"] for c in counted),
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "estimated_input_tokens": estimate,
        "prompt_to_estimate_ratio": round(prompt / estimate, 4) if estimate else None,
        "mean_prompt_tokens_per_case": round(prompt / len(cases), 1) if cases else None,
        "mean_completion_tokens_per_case": round(completion / len(cases), 1) if cases else None,
        "max_prompt_tokens": max((c["prompt_tokens"] for c in counted), default=None),
        "max_completion_tokens": max((c["completion_tokens"] or 0 for c in counted),
                                     default=None),
    }
