"""Build one probe run on the laptop: the upload bundle and the local key.

    python verification/experiments/probe/probe_build.py --run-id ID --model MODEL --plan smoke
    python verification/experiments/probe/probe_build.py --run-id ID --model MODEL --plan main \
        [--thinking off|on] [--sampling greedy|official] [--seeds 295,296,297] [--no-schema]

The bundle (verification/build/<run-id>/) holds the reviewer package for its
model client, probe_run.py, run.json and requests.json. A request is an opaque
ID, the messages and the parameters. Which case, object and arm an ID stands
for, and whether the position is a defect, is written only to
verification/runs/probe/<run-id>/key.json, which stays on the laptop.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFICATION = HERE.parents[1]
sys.path[:0] = [str(HERE), str(VERIFICATION / "src")]

from probe_context import ProbeError, build_messages, check_split, load_case, units  # noqa: E402
from tara_verification.review.llm.reviewer_a import estimate_tokens, findings_schema  # noqa: E402
from tara_verification.review.run_record import utc_now, write_json  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "minerva_stage", HERE.parent / "minerva" / "stage.py")
stage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stage)

PROMPT = HERE / "prompts" / "probe.v1.system.txt"
DEFAULT_SPLIT = VERIFICATION / "datasets" / "v1" / "dev"
# Largest contexts: two defects and the same objects of a clean case.
SMOKE_POSITIONS = (("c-a759a0", "AT-BRK-04-B1"), ("c-22c335", "AT-BRK-04-B1"),
                   ("c-8abcc3", "CSR-BRK-04.2"), ("c-22c335", "CSR-BRK-04.2"))
SMOKE_NO_SCHEMA = (SMOKE_POSITIONS[0], SMOKE_POSITIONS[3])
SMOKE_REPEAT = SMOKE_POSITIONS[0]


def read_json(path: Path):
    return json.loads(Path(path).read_text("utf-8"))


def positions(split: Path) -> list[dict]:
    """Defects: the object of every L-tier defect. Controls: every object of
    the clean cases, and the objects of a benign case that differ from the
    clean case of the same baseline. Labels are read here, on the laptop."""
    split = check_split(split)
    labels = [read_json(split.parent / "labels" / f"{d.name}.json")
              for d in sorted((split / "cases").iterdir())]
    out, clean = [], {}
    for lab in labels:
        cid = lab["case_id"]
        if lab["case_type"] == "clean":
            found = units(load_case(split, cid).tara)
            clean[lab["base"]["tara_sha256"]] = found
            out += [{"case_id": cid, "object_id": o, "role": "control", "defect_id": None}
                    for o in found]
        for d in lab["defects"]:
            if d["tier"] == "L":
                out.append({"case_id": cid, "object_id": d["location"]["object_id"],
                            "role": "defect", "defect_id": d["defect_id"]})
    for lab in labels:
        if lab["case_type"] == "benign":
            base = clean[lab["base"]["tara_sha256"]]
            out += [{"case_id": lab["case_id"], "object_id": o, "role": "control",
                     "defect_id": None}
                    for o, u in units(load_case(split, lab["case_id"]).tara).items()
                    if u.obj != base[o].obj]
    return out


def answer_schema() -> dict:
    return {"type": "object", "additionalProperties": False,
            "required": ["analysis", "findings"],
            "properties": {"analysis": {"type": "string"},
                           "findings": findings_schema()["properties"]["findings"]}}


def request_params(settings: dict, model: str, alias: str, thinking: str, sampling: str,
                   seed: int, schema: bool) -> dict:
    if (thinking == "none") != (model == "gemma-3-27b"):
        raise ProbeError(f"{model} does not take thinking {thinking!r}")
    if sampling == "official":
        if model not in settings["sampling"]["official"]:
            raise ProbeError(f"no official sampling is recorded for {model}")
        sample = settings["sampling"]["official"][model][thinking]
    else:
        sample = settings["sampling"]["greedy"]
    params = {"model": alias, **sample, "seed": seed,
              "max_tokens": settings["max_tokens"][thinking], **settings["thinking"][thinking]}
    if schema:
        params["response_format"] = {"type": "json_schema", "json_schema": {
            "name": "tara_probe_answer", "strict": True, "schema": answer_schema()}}
    return params


def smoke_plan(model: str) -> list[dict]:
    if model == "gemma-3-27b":
        raise ProbeError("Gemma needs no smoke run")
    seed = {"seed": 295, "repeat": 0}
    plan = [{"position": p, "thinking": t, "sampling": s, "schema": True, **seed}
            for t in ("off", "on") for s in ("greedy", "official") for p in SMOKE_POSITIONS]
    plan += [{"position": p, "thinking": "on", "sampling": s, "schema": False, **seed}
             for s in ("greedy", "official") for p in SMOKE_NO_SCHEMA]
    plan += [{"position": SMOKE_REPEAT, "thinking": t, "sampling": "official", "schema": True,
              "seed": 295, "repeat": 1} for t in ("off", "on")]
    return plan


def main_plan(found: list[dict], thinking: str, sampling: str, seeds: list[int],
              schema: bool) -> list[dict]:
    if sampling == "greedy" and len(seeds) != 1:
        raise ProbeError("greedy decoding takes one seed")
    return [{"position": (p["case_id"], p["object_id"]), "thinking": thinking,
             "sampling": sampling, "schema": schema, "seed": s, "repeat": 0}
            for s in seeds for p in found]


def build(*, run_id: str, model: str, plan: list[dict], plan_name: str, split: Path,
          out: Path, key_dir: Path) -> dict:
    if not stage.RUN_ID_RE.match(run_id):
        raise ProbeError(f"bad run ID {run_id!r}")
    split = check_split(split)
    if (key_dir / "key.json").exists():
        raise ProbeError(f"{key_dir} exists; a new build needs a new run ID")
    models, settings = read_json(HERE / "models.json"), read_json(HERE / "settings.json")
    if model not in models or model == "comment":
        raise ProbeError(f"unknown model {model!r}")
    prompt = PROMPT.read_text("utf-8")
    known = {(p["case_id"], p["object_id"]): p for p in positions(split)}
    requests, key = [], {}
    for x in plan:
        pos = known[tuple(x["position"])]
        case = load_case(split, pos["case_id"])
        unit = units(case.tara)[pos["object_id"]]
        messages = build_messages(prompt, case, unit)
        params = request_params(settings, model, models[model]["alias"], x["thinking"],
                                x["sampling"], x["seed"], x["schema"])
        if estimate_tokens(messages) + params["max_tokens"] > settings["context_tokens"]:
            raise ProbeError(f"{pos}: the request does not fit the context")
        body = json.dumps([run_id, messages, params, x["repeat"]], sort_keys=True)
        rid = "r-" + hashlib.sha256(body.encode()).hexdigest()[:12]
        if rid in key:
            raise ProbeError(f"two requests are equal: {pos}")
        requests.append({"id": rid, "messages": messages, "params": params})
        key[rid] = {**pos, "scenario_id": unit.scenario_id, "kind": unit.kind,
                    **{k: x[k] for k in ("thinking", "sampling", "schema", "seed", "repeat")}}
    requests.sort(key=lambda r: r["id"])  # the order says nothing about the positions
    data = json.dumps(requests, indent=1, ensure_ascii=False) + "\n"
    run = {"run_id": run_id, "plan": plan_name, "model": models[model],
           "context_tokens": settings["context_tokens"], "requests": len(requests),
           "requests_sha256": hashlib.sha256(data.encode()).hexdigest(),
           "prompt": {"file": PROMPT.name, "sha256": hashlib.sha256(prompt.encode()).hexdigest()},
           "settings_sha256": hashlib.sha256((HERE / "settings.json").read_bytes()).hexdigest(),
           "dataset_manifest_sha256": hashlib.sha256(
               (split.parent / "manifest.json").read_bytes()).hexdigest(),
           "code": {"commit": stage.git("rev-parse", "HEAD"),
                    "dirty": bool(stage.git("status", "--porcelain", "--", "verification/src",
                                            "verification/experiments/probe"))},
           "staged_at": utc_now()}
    if out.exists():
        shutil.rmtree(out)
    try:
        shutil.copytree(stage.PACKAGE, out / "src" / "tara_verification",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copy2(HERE / "probe_run.py", out / "probe_run.py")
        (out / "requests.json").write_text(data, "utf-8")
        write_json(out / "run.json", run)
        problems = stage.bundle_problems(out)
        if problems:
            raise ProbeError("the bundle failed the label check:\n  " + "\n  ".join(problems))
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    write_json(key_dir / "key.json", {"run": run, "model": model, "split": str(split),
                                      "requests": key})
    return run


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run-id", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--plan", required=True, choices=("smoke", "main"))
    p.add_argument("--thinking", choices=("none", "off", "on"), default="none")
    p.add_argument("--sampling", choices=("greedy", "official"), default="greedy")
    p.add_argument("--seeds", default="295")
    p.add_argument("--no-schema", action="store_true")
    p.add_argument("--split", type=Path, default=DEFAULT_SPLIT)
    a = p.parse_args(argv)
    try:
        plan = smoke_plan(a.model) if a.plan == "smoke" else main_plan(
            positions(a.split), a.thinking, a.sampling, [int(s) for s in a.seeds.split(",")],
            not a.no_schema)
        out = VERIFICATION / "build" / a.run_id
        run = build(run_id=a.run_id, model=a.model, plan=plan, plan_name=a.plan, split=a.split,
                    out=out, key_dir=VERIFICATION / "runs" / "probe" / a.run_id)
    except ProbeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"staged {out}: {run['requests']} requests for {run['model']['alias']}, "
          f"commit {run['code']['commit']}, dirty {run['code']['dirty']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
