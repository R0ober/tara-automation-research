"""Recall and false positives by reason, after the blind reading of step 11.

    python verification/experiments/blind/tally.py --out DIR

Opens DIR/key.json, so it runs only when every judgment is filled in. The
evaluation is run again on the runs that the key names, and each finding gets
the judgment of its item. The numbers of the evaluation do not change; those by
reason stand next to them:

- an L-tier true positive with the judgment "reason wrong" counts as missed;
- a false positive or known-issue finding counts only if judged a real one.

A finding that is judged "not" a false positive does not become a true positive.
Rule findings on M-tier defects were not read and stay as they are.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from sheet import TYPES, check, default_table_path, evaluate, load_table  # noqa: E402

from tara_verification.evaluation.metrics import wilson  # noqa: E402


class TallyError(Exception):
    pass


def judgments(out: Path) -> dict[str, str]:
    judged, problems = check(out)
    if problems:
        raise TallyError(f"the judgments are not complete ({judged} judged)")
    with (out / "judgments.csv").open(encoding="utf-8-sig", newline="") as f:
        first = f.readline()
        f.seek(0)
        rows = csv.DictReader(f, delimiter=";" if first.count(";") > first.count(",") else ",")
        return {r["编号"].zfill(3): r["判定"].strip() for r in rows}


def tally(metrics: dict, answers: dict[tuple[str, int], str]) -> dict:
    """answers: (case, index of the finding) -> judgment, for one run."""
    n, t = len(metrics["cases"]), metrics["totals"]
    judged = {(f["case_id"], f["index"]): f for f in metrics["findings"]
              if f["outcome"] in ("fp", "known_issue")}
    tiers = {(c["case_id"], d["defect_id"]): (d["tier"], d["operator"], d["detected"])
             for c in metrics["cases"] for d in c["defects"]}
    judged.update({(f["case_id"], f["index"]): f for f in metrics["findings"]
                   if f["outcome"] == "tp" and tiers[f["case_id"], f["defect_id"]][0] == "L"})
    if set(judged) != set(answers):
        raise TallyError("the key does not cover the findings of a run")
    wrong = {(f["case_id"], f["defect_id"]) for k, f in judged.items()
             if f["outcome"] == "tp" and answers[k] == "理由错"}
    real = Counter(f["outcome"] for k, f in judged.items() if answers[k] == "是真误报")
    defects, found, right = Counter(), Counter(), Counter()
    for key, (tier, operator, detected) in tiers.items():
        if tier == "L":
            for g in ("all", operator):
                defects[g] += 1
                found[g] += bool(detected)
                right[g] += bool(detected) and key not in wrong
    fp = sum(real.values())
    tp = t["tp"] - len(wrong)
    return {"cases": n,
            "l_recall": {g: {"defects": defects[g], "evaluation": found[g], "by_reason": right[g],
                             "ci95_evaluation": wilson(found[g], defects[g]),
                             "ci95_by_reason": wilson(right[g], defects[g])}
                         for g in sorted(defects)},
            "tp": [t["tp"], tp], "fp": [t["fp"], fp],
            "fp_per_case": [round(t["fp"] / n, 3), round(fp / n, 3)],
            "known_issue": {"findings": t["known_issue"], "real_false_positives": real["known_issue"]},
            "precision": [t["precision"], round(tp / (tp + fp), 3) if tp + fp else None],
            "wrong_reason_with_second_finding": sum(
                any(f["outcome"] == "duplicate" and (f["case_id"], f["defect_id"]) == w
                    for f in metrics["findings"]) for w in wrong)}


def build(out: Path) -> dict:
    answers = judgments(out)  # before the key is opened
    key = json.loads((out / "key.json").read_text("utf-8"))
    result = {}
    for config, dataset, split, run in key["runs"]:
        own = {}
        for item in key["items"]:
            assert item["kind"] in TYPES.values()
            for s in item["sources"]:
                if (s["config"], s["dataset"], s["split"]) == (config, dataset, split):
                    own[s["case_id"], s["index"]] = answers[item["item"]]
        metrics = evaluate(Path(dataset) / "labels", Path(run), None,
                           load_table(default_table_path()))
        result[f"{config} {dataset} {split}"] = tally(metrics, own)
    return result


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args(argv)
    try:
        print(json.dumps(build(a.out), indent=1, ensure_ascii=False))
    except TallyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
