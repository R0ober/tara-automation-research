"""Run T1 and stage T2 on the test split, once each.

    python verification/experiments/decomposed/stage_test.py rules --run-id ID
    python verification/experiments/decomposed/stage_test.py gemma-a --run-id A_ID \
        --b-run-id B_ID --out BUNDLE
    python verification/experiments/decomposed/stage_test.py gemma-b --run-id B_ID \
        --a-run-id A_ID --source-run RUN --out BUNDLE

T1 is the rule reviewer, a local run. T2 is the Gemma configuration of step 10:
reviewer A, then reviewer B on its findings after F1 and F3a (--source-run).
The step 10 code is frozen and has no ledger, so this script checks and
registers the run in the test ledger (split_ledger.py) and then calls that
code unchanged. T3 is staged by stage_d.py --test-config T3.

Always use this script for T1 and T2 on test. report_d.py refuses a run on test
that the ledger does not hold.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import stage_d  # noqa: E402

from tara_verification.review.llm.reviewer_a import ReviewerError  # noqa: E402
from tara_verification.review.llm.split_ledger import (  # noqa: E402
    DEFAULT_TEST_LEDGER, check_test_run, record_test_run, register_test)
from tara_verification.review.rules.__main__ import main as rules_main  # noqa: E402

stage = stage_d.stage
CONFIGS = stage_d.VERIFICATION / "configs"
A_CONFIG, B_CONFIG = CONFIGS / "minerva-gemma3-27b.json", CONFIGS / "minerva-gemma3-27b-b.json"


def _check(dataset: Path, *configs: Path) -> None:
    problems = stage_d.test_problems(dataset, list(configs))
    if problems:
        raise stage_d.StageError("test needs a frozen dataset and committed code:\n  "
                                 + "\n  ".join(problems[:20]))


def rules(run_id: str, *, dataset: Path, runs_dir: Path, ledger: Path) -> None:
    out = Path(runs_dir) / run_id
    if out.exists():
        raise stage_d.StageError(f"{out} exists")
    _check(dataset, A_CONFIG)
    register_test("T1", [run_id], ledger)
    check_test_run("T1", run_id, ledger)
    if rules_main(["--split", str(Path(dataset) / "test"), "--out", str(out)]):
        raise stage_d.StageError("the rule reviewer failed")
    record_test_run("T1", run_id, ledger)


def _stage(run_id: str, *, dataset: Path, out: Path, ledger: Path, config: Path, prompt: str,
           source_run: Path | None = None) -> dict:
    check_test_run("T2", run_id, ledger)
    run = stage.stage(run_id=run_id, cases=None, with_clean=False, clean_run_id=None,
                      dataset=Path(dataset), out=Path(out), config=config, system="bbw",
                      split_name="test", prompt_version=prompt, source_run=source_run)
    record_test_run("T2", run_id, ledger)
    return run


def gemma_a(run_id: str, b_run_id: str, *, dataset: Path, out: Path, ledger: Path) -> dict:
    _check(dataset, A_CONFIG, B_CONFIG)
    register_test("T2", [run_id, b_run_id], ledger)
    return _stage(run_id, dataset=dataset, out=out, ledger=ledger, config=A_CONFIG, prompt="v1")


def gemma_b(run_id: str, a_run_id: str, source_run: Path, *, dataset: Path, out: Path,
            ledger: Path) -> dict:
    _check(dataset, B_CONFIG)
    source = stage_d._json(Path(source_run) / "config.json").get("postfilter") or {}
    if (source.get("source_run_id"), source.get("filters")) != (a_run_id, ["F1", "F3a"]):
        raise stage_d.StageError(f"{source_run} is not {a_run_id} after F1 and F3a")
    return _stage(run_id, dataset=dataset, out=out, ledger=ledger, config=B_CONFIG, prompt="v2",
                  source_run=Path(source_run))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("rules", "gemma-a", "gemma-b"):
        a = sub.add_parser(name)
        a.add_argument("--run-id", required=True)
        if name != "rules":
            a.add_argument("--out", required=True, type=Path)
    sub.choices["gemma-a"].add_argument("--b-run-id", required=True)
    sub.choices["gemma-b"].add_argument("--a-run-id", required=True)
    sub.choices["gemma-b"].add_argument("--source-run", required=True, type=Path)
    a = p.parse_args(argv)
    kw = {"dataset": stage.DEFAULT_DATASET, "ledger": DEFAULT_TEST_LEDGER}
    try:
        if a.command == "rules":
            rules(a.run_id, runs_dir=stage_d.RUNS, **kw)
        else:
            run = (gemma_a(a.run_id, a.b_run_id, out=a.out, **kw) if a.command == "gemma-a"
                   else gemma_b(a.run_id, a.a_run_id, a.source_run, out=a.out, **kw))
            print(f"staged {a.out}: {run['run_id']}, {len(run['cases'])} cases, commit "
                  f"{run['code']['commit']}", file=sys.stderr)
    except (stage_d.StageError, stage.StageError, ReviewerError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
