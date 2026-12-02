"""Command line: python -m tara_verification.review.rules --split DIR --out DIR ..."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .case import CaseError, load_files, load_split
from .engine import review
from .finding import to_jsonl, write_jsonl


class OutputError(Exception):
    """The output directory cannot be used."""


def prepare_out(out: Path, overwrite: bool) -> None:
    """Create the output directory. An existing non-empty directory is cleared
    only with overwrite=True and only if it holds nothing but .jsonl files,
    so the reviewer never deletes files it did not write."""
    if out.exists() and not out.is_dir():
        raise OutputError(f"{out} exists and is not a directory")
    if out.exists() and any(out.iterdir()):
        if not overwrite:
            raise OutputError(f"{out} is not empty; pass --overwrite to replace it")
        foreign = [p.name for p in out.iterdir() if not (p.is_file() and p.suffix == ".jsonl")]
        if foreign:
            raise OutputError(f"{out} holds files the reviewer did not write: "
                              f"{sorted(foreign)}; refusing to delete them")
        for p in out.iterdir():
            p.unlink()
    out.mkdir(parents=True, exist_ok=True)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.review.rules",
        description="Run the rule-based reviewer. Review a split directory and write one "
                    "<case_id>.jsonl per case, or review one TARA file and print the "
                    "findings.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--split", type=Path, help="split directory, for example DATASET/dev")
    src.add_argument("--tara", type=Path, help="one TARA file; needs --item")
    p.add_argument("--item", type=Path, help="item definition for --tara")
    p.add_argument("--spec", type=Path, help="functional specification for --tara (optional)")
    p.add_argument("--out", type=Path, help="output directory for --split")
    p.add_argument("--overwrite", action="store_true",
                   help="replace the .jsonl files in an existing output directory")
    args = p.parse_args(argv)

    try:
        if args.tara is not None:
            if args.item is None:
                raise OutputError("--tara needs --item")
            if args.out is not None:
                raise OutputError("--out is used with --split only; --tara prints to stdout")
            sys.stdout.write(to_jsonl(review(load_files(args.tara, args.item, args.spec))))
            return 0
        if args.out is None:
            raise OutputError("--split needs --out")
        if args.item is not None or args.spec is not None:
            raise OutputError("--item and --spec are used with --tara only")
        cases = load_split(args.split)
        # Review every case before writing anything, so an error leaves no
        # half-filled output directory.
        results = [(case.case_id, review(case)) for case in cases]
        prepare_out(args.out, args.overwrite)
        for case_id, findings in results:
            write_jsonl(args.out / f"{case_id}.jsonl", findings)
        total = sum(len(f) for _, f in results)
    except (CaseError, OutputError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"reviewed {len(cases)} cases, {total} findings, written to {args.out}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
