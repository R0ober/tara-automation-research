"""Command line: python -m tara_verification.crosscheck {export,annotate,compare} ..."""

from __future__ import annotations

import argparse
import json
import os
import sys
from importlib import resources
from pathlib import Path

from ..review.llm.client import ConfigError, load_config, make_client
from ..review.llm.reviewer_a import (ReviewerError, default_run_id, load_runtime_info,
                                     load_split, run_review)
from ..review.run_record import write_json
from .bundle import export
from .compare import REVIEWER, compare, load_decisions
from .targets import CrosscheckError, select

VERIFICATION = Path(__file__).resolve().parents[3]
DEFAULT_BUNDLE = VERIFICATION / "build" / "crosscheck-input"
DEFAULT_RUNS = VERIFICATION / "runs"
BASE_URL_ENV = "TARA_LLM_BASE_URL"


def prompt_path() -> Path:
    return Path(str(resources.files(__package__) / "prompts" / "annotator.system.txt"))


def _run(text: str) -> tuple[str, Path]:
    name, sep, path = text.partition("=")
    if not sep or not name.strip() or not path.strip():
        raise argparse.ArgumentTypeError("expected NAME=RUN_DIR")
    return name.strip(), Path(path.strip())


def cmd_export(args) -> int:
    targets = select(args.dataset)
    export(args.dataset, targets, args.out)
    kinds = {k: sum(1 for t in targets if t.kind == k) for k in ("defect", "benign")}
    print(f"bundle {args.out}: {len(targets)} cases ({kinds['defect']} defect, "
          f"{kinds['benign']} benign)", file=sys.stderr)
    return 0


def cmd_annotate(args) -> int:
    base_url = args.base_url or os.environ.get(BASE_URL_ENV)
    overrides = ({"base_url": {"value": base_url,
                               "source": "--base-url" if args.base_url else BASE_URL_ENV}}
                 if base_url else {})
    config, raw = load_config(args.config, base_url=base_url)
    runtime = load_runtime_info(args.runtime_info) if args.runtime_info else None
    inputs = load_split(args.bundle)
    run_dir = args.runs_dir / (args.run_id or default_run_id(args.config.read_bytes()))
    summary = run_review(inputs=inputs, config=config, config_raw=raw,
                         config_path=args.config, client=make_client(config),
                         run_dir=run_dir, resume=args.resume, overrides=overrides,
                         runtime=runtime, log=lambda m: print(m, file=sys.stderr),
                         prompt_file=prompt_path(), retry_invalid=False, reviewer=REVIEWER)
    c = summary["status_counts"]
    print(f"run {run_dir}: {summary['cases']} cases, ok {c['ok']}, invalid_output "
          f"{c['invalid_output']}, error {c['error']}", file=sys.stderr)
    return 0 if c["error"] == 0 else 1


def cmd_compare(args) -> int:
    runs = dict(args.run)
    if len(runs) != len(args.run):
        raise CrosscheckError("each --run needs its own name")
    if args.decisions is not None and not args.decisions.is_file():
        raise CrosscheckError(f"decisions file {args.decisions} does not exist")
    targets = select(args.dataset)
    rows, summary = compare(args.dataset, targets, runs, load_decisions(args.decisions))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "crosscheck.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), "utf-8")
    write_json(args.out / "summary.json", summary)
    s, rv = summary["status"], summary["review"]
    print(f"{summary['cases']} cases: agree {s['agree']}, disagree {s['disagree']}, "
          f"both_disagree {s['both_disagree']}, invalid {s['invalid']}; "
          f"{len(rv['pending'])} of {rv['needed']} decisions pending", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m tara_verification.crosscheck",
                                description="Cross-check S/L labels with two annotator "
                                            "models and the author's decisions.")
    sub = p.add_subparsers(dest="command", required=True)

    e = sub.add_parser("export", help="write the blind bundle of the in-scope cases")
    e.add_argument("--dataset", required=True, type=Path, help="dataset directory")
    e.add_argument("--out", type=Path, default=DEFAULT_BUNDLE,
                   help=f"bundle directory, must be empty (default: {DEFAULT_BUNDLE})")
    e.set_defaults(func=cmd_export)

    a = sub.add_parser("annotate", help="run one annotator model on a bundle")
    a.add_argument("--bundle", type=Path, default=DEFAULT_BUNDLE, help="bundle directory")
    a.add_argument("--config", required=True, type=Path, help="annotator model config JSON")
    a.add_argument("--run-id", help="run ID (default: <UTC timestamp>-<config hash[:6]>)")
    a.add_argument("--runs-dir", type=Path, default=DEFAULT_RUNS,
                   help=f"parent directory of run records (default: {DEFAULT_RUNS})")
    a.add_argument("--resume", action="store_true",
                   help="continue an existing run; cases with status ok are kept")
    a.add_argument("--base-url", help=f"override the config's base_url (default: "
                                      f"${BASE_URL_ENV} if set)")
    a.add_argument("--runtime-info", type=Path,
                   help="JSON file describing the serving environment")
    a.set_defaults(func=cmd_annotate)

    c = sub.add_parser("compare", help="match annotator runs with the labels")
    c.add_argument("--dataset", required=True, type=Path, help="dataset directory")
    c.add_argument("--run", required=True, action="append", type=_run,
                   metavar="NAME=RUN_DIR", help="annotator run; give it twice")
    c.add_argument("--decisions", type=Path, help="author decisions JSON (optional)")
    c.add_argument("--out", required=True, type=Path,
                   help="directory for crosscheck.jsonl and summary.json")
    c.set_defaults(func=cmd_compare)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (CrosscheckError, ConfigError, ReviewerError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
