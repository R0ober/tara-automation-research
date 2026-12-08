"""Compare annotator runs with the labels; apply the author's decisions.

Per annotator and case:
- valid: the run status is "ok", the parser dropped no malformed finding,
  and the run saw no sign of truncation. Any other result is no valid
  result; the case goes to the author and is left out of kappa. A valid
  empty finding list on a defect case is a miss.
- matched (defect case): at least one finding matches the defect under the
  evaluation rules (evaluation.match.match_case: equal category, location or
  accepted location). Other findings are only recorded.
- matched (benign case): no finding on an object that the benign edit
  touched. Findings elsewhere are only recorded.
- rating, used for kappa: on a defect case, the category of a finding at a
  location of the defect (the label's category if one finding has it), else
  "none"; on a benign case, the category of the first finding on an edited
  object, else "none".

Case status: "agree" when every annotator is valid and matched, "invalid"
when any annotator has no valid result, "both_disagree" when two or more
annotators are valid and none matched, "disagree" otherwise. Every case but
"agree" needs an author decision.

Decisions file (JSON), keyed by case ID:

    {"decisions": {"c-123abc": {"decision": "keep" | "change" | "drop",
                                "reason": "...",
                                "evidence": [{"document", "object_id", "field",
                                              "quote", "relation"}]}}}

- reason is always required. The only allowed reason to drop is that the
  label is wrong and cannot be fixed; the tool cannot check this.
- evidence is optional, but every item given must resolve in the case's
  documents (review.evidence rules). keep on a both_disagree case needs it.
- A decision for a case that needs none, or for an unknown case, is an error.
"""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from pathlib import Path

from ..contract import Evidence, Label
from ..evaluation.match import locations, match_case
from ..evaluation.metrics import EvaluationError, load_run, wilson
from ..review.evidence import Documents, resolve_evidence
from .bundle import source_files
from .stats import CATEGORIES, cohen_kappa, gwet_ac1, raw_agreement
from .targets import CrosscheckError, Target, read_json

REVIEWER = "annotator"
ANNOTATORS = 2
DECISIONS = ("keep", "change", "drop")
STATUSES = ("agree", "disagree", "both_disagree", "invalid")


def sha256(path: Path) -> str:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError as exc:
        raise CrosscheckError(f"cannot read {path}: {exc}") from exc


def annotator_prompt_sha256() -> str:
    path = resources.files(__package__) / "prompts" / "annotator.system.txt"
    return hashlib.sha256(path.read_text("utf-8").encode("utf-8")).hexdigest()


def load_annotations(runs: dict[str, Path], dataset: Path,
                     targets: list[Target]) -> dict[str, dict]:
    """Read each run and check that it is an annotator run with the annotator
    prompt over exactly the files of the in-scope cases."""
    if len(runs) != ANNOTATORS:
        raise CrosscheckError(f"the cross-check needs {ANNOTATORS} annotator runs, "
                              f"got {len(runs)}")
    prompt = annotator_prompt_sha256()
    out = {}
    for name, run_dir in runs.items():
        try:
            run = load_run(Path(run_dir), annotator=True)
        except (EvaluationError, KeyError) as exc:
            raise CrosscheckError(f"run {name}: {exc}") from exc
        config = run["config"]
        if config.get("reviewer") != REVIEWER:
            raise CrosscheckError(f"run {name}: {run_dir} is not an annotator run "
                                  f"(reviewer {config.get('reviewer')!r})")
        if config["prompt"]["sha256"] != prompt:
            raise CrosscheckError(f"run {name}: the prompt is not the annotator prompt")
        resolved = config["model_config_resolved"]
        if resolved["backend"] != "fake" and not config.get("runtime"):
            raise CrosscheckError(f"run {name}: no runtime info (model file and image); "
                                  f"run annotate with --runtime-info")
        missing = sorted({t.case_id for t in targets} - set(run["cases"]))
        if missing:
            raise CrosscheckError(f"run {name}: cases missing: {missing}")
        hashes = config.get("input_hashes") or {}
        for t in targets:
            for file, src in source_files(dataset, t).items():
                key = f"cases/{t.case_id}/{file}"
                if hashes.get(key) != sha256(src):
                    raise CrosscheckError(f"run {name}: {key} differs from the dataset")
        out[name] = run
    models = [r["config"]["model_config_resolved"]["model"] for r in out.values()]
    if len(set(models)) != len(models):
        raise CrosscheckError(f"two runs used the same model: {models}")
    settings = {name: annotator_record(r)["sampling"] for name, r in out.items()}
    if len({json.dumps(s, sort_keys=True) for s in settings.values()}) != 1:
        raise CrosscheckError(f"the runs used different settings: {settings}")
    return out


def annotation(target: Target, status: dict, findings: list[dict]) -> dict:
    """One annotator's result on one case."""
    dropped = status.get("n_dropped") or 0
    valid = (status.get("status") == "ok" and not dropped
             and not status.get("suspected_truncation"))
    rec = {"valid": valid, "status": status.get("status"), "error": status.get("error"),
           "dropped_findings": dropped,
           "suspected_truncation": bool(status.get("suspected_truncation")),
           "findings": len(findings), "rating": None, "matched": None, "finding": None}
    if not valid:
        return rec
    if target.defect is not None:
        d = target.defect
        label = Label(target.case_id, None, target.split, target.case_type, 0, (d,))
        hit = match_case(label, findings, None).detected[d.defect_id]
        places = locations(d)
        at = [i for i, f in enumerate(findings)
              if (f["location"]["scenario_id"], f["location"]["object_id"]) in places]
        rec["matched"] = hit is not None
        rec["finding"] = hit if hit is not None else (at[0] if at else None)
    else:
        at = [i for i, f in enumerate(findings)
              if f["location"]["object_id"] in target.edited_objects]
        rec["matched"] = not at
        rec["finding"] = at[0] if at else None
    rec["rating"] = (findings[rec["finding"]]["category"] if rec["finding"] is not None
                     else "none")
    return rec


def case_status(models: dict[str, dict]) -> str:
    if any(not m["valid"] for m in models.values()):
        return "invalid"
    misses = sum(1 for m in models.values() if not m["matched"])
    if misses == 0:
        return "agree"
    return "both_disagree" if misses == len(models) >= 2 else "disagree"


def label_view(target: Target) -> dict:
    if target.defect is None:
        return {"category": "none", "edited_objects": list(target.edited_objects)}
    d = target.defect
    loc = lambda x: {"scenario_id": x.scenario_id, "object_id": x.object_id,  # noqa: E731
                     "field": x.field}
    return {"category": d.category, "operator": d.operator, "tier": d.tier,
            "location": loc(d.location),
            "accepted_locations": [loc(x) for x in d.accepted_locations]}


def rows_for(dataset: Path, targets: list[Target], runs: dict[str, dict]) -> list[dict]:
    rows = []
    for t in targets:
        models = {name: annotation(t, run["cases"][t.case_id]["status"],
                                   run["cases"][t.case_id]["findings"])
                  for name, run in runs.items()}
        status = case_status(models)
        rows.append({"case_id": t.case_id, "split": t.split, "system": t.system,
                     "case_type": t.case_type, "kind": t.kind, "source": t.source,
                     "label": label_view(t), "models": models,
                     "models_matched": sum(1 for m in models.values() if m["matched"]),
                     "status": status, "review_needed": status != "agree",
                     "decision": None})
    return rows


def load_decisions(path: Path | None) -> dict[str, dict]:
    if path is None:
        return {}
    data = read_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("decisions"), dict):
        raise CrosscheckError(f'{path}: expected {{"decisions": {{case_id: ...}}}}')
    return data["decisions"]


def apply_decisions(rows: list[dict], decisions: dict[str, dict], dataset: Path,
                    targets: list[Target]) -> None:
    """Check every decision and attach it to its row; raise on any problem."""
    by_id = {r["case_id"]: r for r in rows}
    target_of = {t.case_id: t for t in targets}
    problems = []
    for cid, dec in sorted(decisions.items()):
        row = by_id.get(cid)
        if row is None:
            problems.append(f"{cid}: not a cross-checked case")
            continue
        if not row["review_needed"]:
            problems.append(f"{cid}: both annotators agree with the label; no decision")
            continue
        if not isinstance(dec, dict) or dec.get("decision") not in DECISIONS:
            problems.append(f"{cid}: decision must be one of {DECISIONS}")
            continue
        if not isinstance(dec.get("reason"), str) or not dec["reason"].strip():
            problems.append(f"{cid}: a reason is required")
            continue
        evidence = dec.get("evidence") or []
        if row["status"] == "both_disagree" and dec["decision"] == "keep" and not evidence:
            problems.append(f"{cid}: keeping a label that no annotator matched needs "
                            f"evidence from the documents")
            continue
        if evidence:
            if not isinstance(evidence, list):
                problems.append(f"{cid}: evidence must be a list")
                continue
            files = source_files(dataset, target_of[cid])
            try:
                docs = Documents.from_texts(*(p.read_text("utf-8") for p in files.values()))
            except OSError as exc:
                raise CrosscheckError(f"{cid}: cannot read the case: {exc}") from exc
            for i, e in enumerate(evidence):
                try:
                    ok = resolve_evidence(Evidence.from_dict(e), docs)["resolved"]
                except (KeyError, TypeError, AttributeError):
                    ok = False
                if not ok:
                    problems.append(f"{cid}: evidence #{i} does not resolve")
        row["decision"] = {"decision": dec["decision"], "reason": dec["reason"],
                           "evidence": evidence}
    if problems:
        raise CrosscheckError("bad decisions: " + "; ".join(problems))


def annotator_record(run: dict) -> dict:
    c = run["config"]
    resolved = c["model_config_resolved"]
    return {"run_id": c["run_id"], "model": resolved["model"],
            "backend": resolved["backend"],
            "sampling": {k: resolved.get(k) for k in
                         ("temperature", "top_p", "seed", "max_tokens", "context_tokens",
                          "response_format")},
            "model_config_sha256": c["model_config_sha256"],
            "prompt_sha256": c["prompt"]["sha256"],
            "runtime": c.get("runtime"), "code": c.get("code")}


def summarize(rows: list[dict], runs: dict[str, dict]) -> dict:
    names = list(runs)
    per_model = {}
    for name in names:
        valid = [r for r in rows if r["models"][name]["valid"]]
        k = sum(1 for r in valid if r["models"][name]["matched"])
        per_model[name] = {"valid": len(valid), "invalid": len(rows) - len(valid),
                           "matched": k,
                           "agreement": round(k / len(valid), 4) if valid else None,
                           "agreement_ci95": wilson(k, len(valid))}
    between = None
    if len(names) == 2:
        a, b = names
        both = [r for r in rows if r["models"][a]["valid"] and r["models"][b]["valid"]]
        pairs = [(r["models"][a]["rating"], r["models"][b]["rating"]) for r in both]
        hit = lambda r, n: r["models"][n]["matched"]  # noqa: E731
        rnd = lambda x: None if x is None else round(x, 4)  # noqa: E731
        between = {
            "annotators": names, "n": len(both), "excluded_invalid": len(rows) - len(both),
            "categories": list(CATEGORIES),
            "raw_agreement": rnd(raw_agreement(pairs)),
            "cohen_kappa": rnd(cohen_kappa(pairs)),
            "gwet_ac1": rnd(gwet_ac1(pairs)),
            "match_table": {
                "both_matched": sum(1 for r in both if hit(r, a) and hit(r, b)),
                f"only_{a}": sum(1 for r in both if hit(r, a) and not hit(r, b)),
                f"only_{b}": sum(1 for r in both if hit(r, b) and not hit(r, a)),
                "neither": sum(1 for r in both if not hit(r, a) and not hit(r, b))},
            "note": "agreement between two annotator models, not human inter-annotator "
                    "agreement",
        }
    needed = [r for r in rows if r["review_needed"]]
    pending = sorted(r["case_id"] for r in needed if r["decision"] is None)

    def tally(group: list[dict]) -> dict:
        """Decisions of a group; a case that needed none counts as "agreed"."""
        out = dict.fromkeys((*DECISIONS, "pending", "agreed"), 0)
        for r in group:
            if not r["review_needed"]:
                out["agreed"] += 1
            else:
                out[r["decision"]["decision"] if r["decision"] else "pending"] += 1
        return out

    return {
        "annotators": {name: annotator_record(run) for name, run in runs.items()},
        "cases": len(rows),
        "by_kind": {k: sum(1 for r in rows if r["kind"] == k) for k in ("defect", "benign")},
        "status": {s: sum(1 for r in rows if r["status"] == s) for s in STATUSES},
        "per_model": per_model,
        "between_models": between,
        "review": {
            "needed": len(needed), "pending": pending, "complete": not pending,
            "decisions": tally(needed),
            "by_models_matched": {str(k): tally([r for r in rows
                                                 if r["models_matched"] == k])
                                  for k in range(len(names) + 1)},
            "both_disagree": tally([r for r in needed if r["status"] == "both_disagree"]),
            "invalid": tally([r for r in needed if r["status"] == "invalid"]),
        },
        "case_ids": [r["case_id"] for r in rows],
    }


def compare(dataset: Path, targets: list[Target], runs: dict[str, Path],
            decisions: dict[str, dict]) -> tuple[list[dict], dict]:
    loaded = load_annotations(runs, dataset, targets)
    rows = rows_for(dataset, targets, loaded)
    apply_decisions(rows, decisions, dataset, targets)
    return rows, summarize(rows, loaded)
