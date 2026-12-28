"""False positives in three classes, and totals that are safe for holdout.

    python verification/experiments/decomposed/report_d.py --dataset DATASET --run RUN \
        [--model-run RUN ...] [--out FILE] [--holdout-look N | --test-config T1|T2|T3]

Works for any run in the reviewer A format. Labels are read here, on the
laptop. TP, FP and FN are those of the evaluation (main view). Each false
positive gets one class, by these rules in this order:

- a, baseline object, if the clean case of the same baseline has a finding
  with the same category, scenario, object and field. The defect of the case
  did not cause it, even if it sits on the same object.
- c, object with a defect: the object is the location or an accepted location
  of a defect of the case, so the place is right and the category is wrong.
- a, if the object exists in the clean case. "unchanged" or "edited" says
  whether its text (children left out) equals that of the clean case.
- b, correct added step: the object is not in the clean case, and the case
  holds no defect.
- other: an added object of a case with a defect elsewhere.

A finding on an object with a known baseline issue is neither TP nor FP in the
evaluation, whatever its reason. These findings are listed as "known", with the
code of the issue, so that the reason can be read: with another reason than
the known issue, the finding is a false positive "by reason".

Distinct findings of class a are counted by (category, scenario, object).
A match with the right category and a wrong reason counts as a TP here. It is
found by reading, and only on v1 dev and tune.

Recall has Wilson 95% intervals, by operator and by tier. "fp_upper_bound"
counts every known-issue finding as a false positive. --model-run names the
runs with the model calls behind a hybrid run; for each, the requests, budget
stops, suspected truncations and model time are given.

The split (dev or test) is the one that the run reviewed. A run on test needs
--test-config, and its runs must be registered for that configuration in the
test ledger. The same rule as for holdout applies: totals only, no file.

A holdout dataset needs --holdout-look with a look that the ledger holds.
Then only totals are printed: no case, object or claim, and no file.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))

from tara_verification.evaluation.issues import default_table_path, load_table  # noqa: E402
from tara_verification.evaluation.metrics import evaluate, wilson  # noqa: E402
from tara_verification.review.llm.reviewer_d import DEFAULT_LEDGER  # noqa: E402
from tara_verification.review.llm.split_ledger import (  # noqa: E402
    DEFAULT_TEST_LEDGER, entries, is_test)
from tara_verification.review.llm.units import walk  # noqa: E402


class ReportError(Exception):
    pass


def _json(path: Path):
    return json.loads(Path(path).read_text("utf-8"))


def objects(tara: dict) -> dict[str, str]:
    """Attack-tree nodes, goals and requirements by ID, as text without children."""
    out = {}
    for s in tara["threat_scenarios_and_attack_trees"]:
        found = [(n["node_id"], {k: v for k, v in n.items() if k != "children"})
                 for n, _ in walk(s.get("attack_tree"))]
        treatment = s.get("proposed_risk_treatment") or {}
        found += [(g["goal_id"], g) for g in treatment.get("cybersecurity_goals") or []]
        found += [(r["requirement_id"], r)
                  for r in treatment.get("cybersecurity_requirements") or []]
        found.append((s["threat_scenario_id"], None))
        out.update((i, json.dumps(o, sort_keys=True)) for i, o in found)
    return out


def _key(f: dict) -> tuple:
    loc = f["location"]
    return f["category"], loc["scenario_id"], loc["object_id"], loc["field"]


def split_of(config: dict) -> str:
    """The split a run reviewed, by its record: "dev" or "test"."""
    dataset = config.get("dataset") or {}
    split_dir = dataset.get("split_dir") or ""
    return "test" if dataset.get("split") == "test" or is_test(Path(split_dir)) else "dev"


def check_test_report(config: dict, model_runs: list[dict], name: str | None,
                      ledger: Path) -> None:
    """Every run behind a report on test must be registered for its configuration."""
    known = {e["config"]: set(e["planned"]) for e in entries(ledger)}
    if name not in known:
        raise ReportError("a report on test needs --test-config with a registered configuration")
    own = [config.get("llm_run_id", config.get("run_id"))] + [r["run_id"] for r in model_runs]
    if set(own) - known[name]:
        raise ReportError(f"a run of the report is not registered for {name}")
    if "llm_run_id" in config and config.get("rules_run_id") not in known.get("T1", ()):
        raise ReportError("the rule run is not the registered run of T1")


def classify(dataset: Path, run_dir: Path, metrics: dict) -> dict:
    """{"rows": one per false positive, "known": one per finding on a known
    baseline issue, "added_correct": IDs of the correct added steps of the run's
    cases}."""
    cases = {c["case_id"] for c in metrics["cases"]}
    labels = {cid: _json(dataset / "labels" / f"{cid}.json") for cid in cases}
    split = split_of(_json(Path(run_dir) / "config.json"))
    taras = {cid: objects(_json(dataset / split / "cases" / cid / "tara.json")) for cid in cases}
    clean = {lab["base"]["tara_sha256"]: cid for cid, lab in labels.items()
             if lab["case_type"] == "clean"}
    missing = {lab["base"]["tara_sha256"] for lab in labels.values()} - set(clean)
    if missing:
        raise ReportError("the run has no clean case for a baseline")
    on_clean: dict[str, set] = {cid: set() for cid in clean.values()}
    for cid in on_clean:
        doc = _json(Path(run_dir) / "cases" / cid / "findings.json")
        on_clean[cid] = {_key(f) for f in doc["findings"]}

    rows = []
    for f in metrics["findings"]:
        if f["outcome"] != "fp":
            continue
        cid = f["case_id"]
        lab, base = labels[cid], clean[labels[cid]["base"]["tara_sha256"]]
        loc = f["location"]
        oid = loc["object_id"]
        places = {(x["scenario_id"], x["object_id"]) for d in lab["defects"]
                  for x in (d["location"], *d["accepted_locations"])}
        in_clean = oid in taras[base] or oid == "tara_metadata"
        state = None
        if _key(f) in on_clean[base]:
            cls = "a"
        elif (loc["scenario_id"], oid) in places:
            cls = "c"
        elif in_clean:
            cls = "a"
        elif not lab["defects"]:
            cls = "b"
        else:
            cls = "other"
        if cls == "a":
            state = "unchanged" if taras[cid].get(oid) == taras[base].get(oid) else "edited"
        rows.append({"class": cls, "state": state, "case_id": cid, "category": f["category"],
                     "scenario_id": loc["scenario_id"], "object_id": oid,
                     "field": loc["field"], "claim": f["claim"]})
    added = [(cid, oid) for cid, lab in sorted(labels.items()) if lab["case_type"] == "benign"
             for oid in taras[cid] if oid not in taras[clean[lab["base"]["tara_sha256"]]]]
    known = [{"case_id": f["case_id"], "issue": f["known_issue"], "category": f["category"],
              **f["location"], "claim": f["claim"]}
             for f in metrics["findings"] if f["outcome"] == "known_issue"]
    return {"rows": rows, "known": known, "added_correct": added}


def totals(metrics: dict, classes: dict, summary: dict) -> dict:
    """Numbers only: nothing here names a case or an object."""
    rows, n = classes["rows"], len(metrics["cases"])
    t = metrics["totals"]
    base = [r for r in rows if r["class"] == "a"]
    recall: dict[str, dict] = {}
    tiers = {t: {"defects": 0, "tp": 0} for t in ("L", "M")}
    for c in metrics["cases"]:
        for d in c["defects"]:
            group = recall.setdefault(f"{d['tier']} {d['category']} {d['operator']}",
                                      {"defects": 0, "tp": 0})
            for r in (group, tiers[d["tier"]]):
                r["defects"] += 1
                r["tp"] += int(d["detected"])
    for r in (*recall.values(), *tiers.values()):
        r["ci95"] = wilson(r["tp"], r["defects"])
    reported = {(r["case_id"], r["object_id"]) for r in rows if r["class"] == "b"}
    requests = summary.get("requests") or {}
    return {
        "cases": n, "status_counts": metrics["reviewer"]["status_counts"],
        "tp_fp_fn": [t["tp"], t["fp"], t["fn"]],
        "duplicate": t["duplicate"], "known_issue": t["known_issue"],
        "precision": t["precision"],
        "precision_without_clean_cases": t["precision_without_clean_cases"],
        "fp_per_case": round(t["fp"] / n, 3),
        "fp_upper_bound": {"findings": t["fp"] + t["known_issue"],
                           "per_case": round((t["fp"] + t["known_issue"]) / n, 3)},
        "recall_by_tier": tiers,
        "recall": dict(sorted(recall.items())),
        "a_baseline_objects": {
            "findings": len(base), "per_case": round(len(base) / n, 3),
            "distinct": len({(r["category"], r["scenario_id"], r["object_id"]) for r in base}),
            "distinct_unchanged": len({(r["category"], r["scenario_id"], r["object_id"])
                                       for r in base if r["state"] == "unchanged"}),
            "on_edited_text": sum(r["state"] == "edited" for r in base)},
        "b_correct_added_steps": {"steps": len(classes["added_correct"]),
                                  "steps_reported": len(reported)},
        "c_wrong_category": sum(r["class"] == "c" for r in rows),
        "other_fp": sum(r["class"] == "other" for r in rows),
        "distinct_requests": requests.get("distinct"),
        "budget_stops": requests.get("budget_stops"),
        "invalid_requests": requests.get("invalid"),
        "latency_s": summary.get("latency_s")}


def model_run(run_dir: Path) -> dict:
    """Requests, budget stops, truncations and model time of one run; numbers only."""
    summary = _json(Path(run_dir) / "summary.json")
    requests = summary.get("requests") or {}
    latency = summary.get("latency_s")
    if latency is None:  # reviewer A of step 10 has it per case only
        latency = sum(_json(p)["latency_s"] for p in Path(run_dir).glob("cases/*/status.json"))
    return {"run_id": summary["run_id"],
            "requests": requests.get("distinct", summary.get("model_calls")),
            "budget_stops": requests.get("budget_stops"),
            "suspected_truncations": len(summary.get("suspected_truncation_cases") or []),
            "status_counts": summary.get("status_counts"), "latency_s": round(latency, 1)}


def report(dataset: Path, run_dir: Path) -> tuple[dict, dict]:
    metrics = evaluate(Path(dataset) / "labels", Path(run_dir), None,
                       load_table(default_table_path()))
    classes = classify(Path(dataset), Path(run_dir), metrics)
    summary = Path(run_dir) / "summary.json"
    return totals(metrics, classes, _json(summary) if summary.is_file() else {}), classes


def is_holdout(path: Path) -> bool:
    return "holdout" in {p.lower() for p in (*Path(path).parts, *Path(path).resolve().parts)}


def main(argv: list[str] | None = None, *, ledger: Path = DEFAULT_LEDGER,
         test_ledger: Path = DEFAULT_TEST_LEDGER) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dataset", required=True, type=Path)
    p.add_argument("--run", required=True, type=Path)
    p.add_argument("--model-run", type=Path, action="append", default=[])
    p.add_argument("--out", type=Path, help="write totals and rows as JSON (not for holdout)")
    p.add_argument("--holdout-look", type=int)
    p.add_argument("--test-config")
    a = p.parse_args(argv)
    # The run says what it reviewed, so another spelling of the path does not help.
    held_out = is_holdout(a.dataset) or is_holdout(a.run)
    on_test = is_test(a.run)
    try:
        config = _json(a.run / "config.json")
        split = str((config.get("dataset") or {}).get("split_dir") or "")
        held_out = is_holdout(a.dataset) or is_holdout(Path(split))
        on_test = split_of(config) == "test"
        if held_out:
            looks = {e["look"] for e in _json(ledger)} if Path(ledger).exists() else set()
            if a.holdout_look not in looks:
                raise ReportError("a holdout report needs --holdout-look with a recorded look")
            if a.out:
                raise ReportError("a holdout report is not written to a file")
        if on_test:
            check_test_report(config, [_json(r / "summary.json") for r in a.model_run],
                              a.test_config, test_ledger)
            if a.out:
                raise ReportError("a report on test is not written to a file")
        elif a.test_config:
            raise ReportError("the run is not on test; drop --test-config")
        numbers, classes = report(a.dataset, a.run)
        if a.model_run:
            numbers["model_runs"] = [model_run(r) for r in a.model_run]
    except ReportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        if not (held_out or on_test):
            raise
        print(f"error: {type(exc).__name__} (details withheld for holdout and test)",
              file=sys.stderr)
        return 2
    print(json.dumps(numbers, indent=1))
    if held_out or on_test:
        return 0
    counts = Counter((r["class"], r["state"], r["category"], r["object_id"], r["field"],
                      r["claim"]) for r in classes["rows"])
    for (cls, state, category, oid, field, claim), n in sorted(
            counts.items(), key=lambda x: (x[0][0], x[0][3], -x[1])):
        print(f"{cls} {state or '-'} x{n} {category} {oid} {field}: {claim}")
    known = Counter((r["issue"], r["category"], r["object_id"], r["field"], r["claim"])
                    for r in classes["known"])
    for (issue, category, oid, field, claim), n in sorted(known.items()):
        print(f"known {issue} x{n} {category} {oid} {field}: {claim}")
    if a.out:
        a.out.write_text(json.dumps({"totals": numbers, **classes}, indent=1,
                                    ensure_ascii=False) + "\n", "utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
