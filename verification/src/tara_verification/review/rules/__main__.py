"""Command line: python -m tara_verification.review.rules --split DIR --out RUN_DIR ..."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..run_record import utc_now
from .case import CaseError, load_files, load_split, load_split_context
from .engine import review
from .finding import to_jsonl
from .run import RunError, prepare_run_dir, write_run


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.review.rules",
        description="Run the rule-based reviewer. Review a split directory into a run "
                    "directory that tara_verification.evaluation reads, or review one "
                    "TARA file and print the findings.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--split", type=Path, help="split directory, for example DATASET/dev")
    src.add_argument("--tara", type=Path, help="one TARA file; needs --item; prints findings")
    p.add_argument("--tara-file", type=Path,
                   help="with --split: review this TARA with the split context instead of "
                        "cases/ (clean baseline); the case ID is the content hash of the file")
    p.add_argument("--item", type=Path, help="item definition for --tara")
    p.add_argument("--spec", type=Path, help="functional specification for --tara (optional)")
    p.add_argument("--out", type=Path, help="run directory for --split")
    p.add_argument("--overwrite", action="store_true",
                   help="replace an existing rule-reviewer run directory")
    args = p.parse_args(argv)

    try:
        if args.tara is not None:
            if args.item is None:
                raise RunError("--tara needs --item")
            if args.out is not None or args.tara_file is not None:
                raise RunError("--out and --tara-file are used with --split only; "
                               "--tara prints to stdout")
            sys.stdout.write(to_jsonl(review(load_files(args.tara, args.item, args.spec))))
            return 0
        if args.out is None:
            raise RunError("--split needs --out")
        if args.item is not None or args.spec is not None:
            raise RunError("--item and --spec are used with --tara only")
        started_at = utc_now()
        cases = ([load_split_context(args.split, args.tara_file)]
                 if args.tara_file is not None else load_split(args.split))
        if not cases:
            raise RunError(f"no cases found in {args.split}")
        # Review every case before writing anything, so an error leaves no
        # half-filled run directory.
        results = [(case, review(case)) for case in cases]
        prepare_run_dir(args.out, args.overwrite)
        summary = write_run(args.out, args.split, results, args.tara_file, started_at)
    except (CaseError, RunError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"reviewed {summary['cases']} cases, {summary['findings']} findings, "
          f"run written to {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
