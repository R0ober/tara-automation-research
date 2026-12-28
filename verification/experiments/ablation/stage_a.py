"""Build the Minerva bundle of the ablation: reviewer A with Qwen3.6-35B-A3B.

    python verification/experiments/ablation/stage_a.py --run-id ID --dataset DATASET

DATASET is v1 or dev-ext/tune; its dev split is staged. The bundle is built by
minerva/stage.py (frozen, called unchanged), with its label check. This script
adds run_a.py and the pins of the model, and checks that every case fits the
context. It is written to verification/build/ID/.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFICATION = HERE.parents[1]
sys.path[:0] = [str(HERE), str(VERIFICATION / "src")]

import run_a  # noqa: E402

from tara_verification.review.llm.reviewer_a import (  # noqa: E402
    ReviewerError, build_messages, check_context, load_prompt, load_split)
from tara_verification.review.run_record import write_json  # noqa: E402

_spec = importlib.util.spec_from_file_location("minerva_stage", HERE.parent / "minerva/stage.py")
stage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stage)

CONFIG = HERE / "qwen3.6-35b-a3b-a-b8192-c48k.json"
MODEL = "qwen3.6-35b-a3b"
MODELS = HERE.parent / "probe" / "models.json"


def build(run_id: str, dataset: Path, out: Path) -> dict:
    split = Path(dataset) / "dev"
    run_a.check_dev(split)
    config, _, _ = run_a.load_request_config(CONFIG)
    inputs, prompt = load_split(split), load_prompt("v1")
    estimates = [check_context(build_messages(prompt, inputs.contexts[c].item_text,
                                              inputs.contexts[c].spec_text, text), config)
                 for c, text in inputs.cases.items()]
    model = json.loads(MODELS.read_text("utf-8"))[MODEL]
    if model["alias"] != config.model:
        raise stage.StageError(f"{CONFIG} is not a config of {MODEL}")
    run = stage.stage(run_id=run_id, cases=None, with_clean=False, clean_run_id=None,
                      dataset=Path(dataset), out=out, config=CONFIG, system="bbw",
                      prompt_version="v1")
    (out / "ablation").mkdir()
    shutil.copy2(HERE / "run_a.py", out / "ablation")
    run = {**run, "model": model, "context_tokens": config.context_tokens,
           "requests": len(estimates), "max_estimated_input_tokens": max(estimates)}
    # stage.py looks at src and configs only; this directory counts as code too.
    run["code"]["dirty"] = run["code"]["dirty"] or stage._changed("verification/experiments/ablation")
    write_json(out / "run.json", run)
    problems = stage.bundle_problems(out)
    if problems:
        shutil.rmtree(out)
        raise stage.StageError("the bundle failed the label check: " + "; ".join(problems))
    return run


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run-id", required=True)
    p.add_argument("--dataset", required=True, type=Path)
    a = p.parse_args(argv)
    try:
        run = build(a.run_id, a.dataset, VERIFICATION / "build" / a.run_id)
    except (stage.StageError, ReviewerError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"staged verification/build/{a.run_id}: {run['requests']} requests, largest input "
          f"{run['max_estimated_input_tokens']} (estimate) of {run['context_tokens']}, "
          f"commit {run['code']['commit']}, dirty {run['code']['dirty']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
