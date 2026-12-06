"""Command line: python -m tara_verification.evaluation --labels ... --run ... --out ..."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .issues import default_table_path, load_table
from .metrics import EvaluationError, evaluate
from .report import render


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.evaluation",
        description="Match reviewer findings to labels and write metrics.json and report.md.")
    p.add_argument("--labels", required=True, type=Path, help="labels directory of the dataset")
    p.add_argument("--run", required=True, type=Path, help="reviewer run directory")
    p.add_argument("--clean-run", type=Path, help="reviewer run on the clean baseline")
    p.add_argument("--out", required=True, type=Path, help="output directory")
    p.add_argument("--issues", type=Path, default=default_table_path(),
                   help="known-issues table (default: the packaged baseline_issues.json)")
    args = p.parse_args(argv)
    try:
        metrics = evaluate(args.labels, args.run, args.clean_run, load_table(args.issues))
    except (EvaluationError, KeyError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "metrics.json").write_text(
        json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", "utf-8")
    (args.out / "report.md").write_text(render(metrics), "utf-8")
    t = metrics["totals"]
    print(f"wrote {args.out}: TP {t['tp']}, FP {t['fp']}, FN {t['fn']}, "
          f"precision {t['precision']}, recall {t['recall']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
