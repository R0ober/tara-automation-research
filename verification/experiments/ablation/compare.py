"""The columns of the ablation side by side, on v1 dev and tune.

    python verification/experiments/ablation/compare.py --dataset DATASET \
        --column NAME=HYBRID_RUN [--column ...]

Each run is a hybrid run (rules + LLM part after F2). The numbers are those of
report_d.py. Labels are read here, on the laptop. Holdout and test are refused.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "decomposed")]

import report_d  # noqa: E402
import run_a  # noqa: E402


def rows(dataset: Path, columns: dict[str, Path]) -> list[list[str]]:
    run_a.check_dev(Path(dataset) / "dev")
    reports = {}
    for name, run in columns.items():
        run_a.check_dev(Path(report_d._json(Path(run) / "config.json")["dataset"]["split_dir"]))
        reports[name] = report_d.report(Path(dataset), Path(run))[0]

    def recall(r: dict | None) -> str:
        return "-" if r is None else f"{r['tp']}/{r['defects']}"

    out = [["", *reports]]
    out.append(["TP/FP/FN", *("/".join(map(str, r["tp_fp_fn"])) for r in reports.values())])
    for tier in ("M", "L"):
        out.append([f"{tier} recall", *(recall(r["recall_by_tier"].get(tier))
                                        for r in reports.values())])
    out.append(["FP per case", *(f"{r['fp_per_case']:.3f}" for r in reports.values())])
    out.append(["Known issues", *(str(r["known_issue"]) for r in reports.values())])
    first = next(iter(reports.values()))
    for key in first["recall"]:
        if key.startswith("L "):
            out.append([key, *(recall(r["recall"].get(key)) for r in reports.values())])
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dataset", required=True, type=Path)
    p.add_argument("--column", required=True, action="append", metavar="NAME=RUN")
    a = p.parse_args(argv)
    table = rows(a.dataset, dict(c.split("=", 1) for c in a.column))
    for i, row in enumerate(table):
        print("| " + " | ".join(row) + " |")
        if i == 0:
            print("|" + "---|" * len(row))
    return 0


if __name__ == "__main__":
    sys.exit(main())
