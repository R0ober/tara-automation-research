"""Generate final TARA risk determinations and mitigations for all attack trees."""

from __future__ import annotations

import argparse
from pathlib import Path

from langchain_core.language_models import BaseChatModel

from tara_generation import config
from tara_generation.impact_determination import consolidate


def run_batch(
    model: BaseChatModel,
    item_path: Path,
    attack_trees_path: Path,
    output_path: Path,
    *,
    and_gate_rule: str = "min",
) -> bool:
    """Executes deterministic risk determination and LLM mitigation generation."""
    try:
        print(f"Loading item definition from {item_path}...", flush=True)
        print(f"Loading attack trees from {attack_trees_path}...", flush=True)

        consolidate.generate_tara_report(
            attack_trees_path=attack_trees_path,
            item_path=item_path,
            output_path=output_path,
            model=model,
            and_gate_rule=and_gate_rule,
        )

        print(f"Successfully generated final TARA report at {output_path}", flush=True)
        return True
    except Exception as error:
        print(f"Stage 4 execution failed: {type(error).__name__}: {error}", flush=True)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path, help="Path to item-definition.json")
    parser.add_argument("--trees", required=True, type=Path, help="Path to attack-trees.json from Stage 3")
    parser.add_argument("--output", required=True, type=Path, help="Path to output tara-report.json")
    parser.add_argument(
        "--and-gate-rule",
        choices=["min", "max"],
        default="min",
        help="Deterministic feasibility aggregation rule for AND_GATE nodes (default: min).",
    )
    args = parser.parse_args()

    model = config.create_chat_model(config.ATTACK_PATH_CHAT)

    if not run_batch(model, args.item, args.trees, args.output, and_gate_rule=args.and_gate_rule):
        parser.exit(1, f"Stage 4 consolidation failed. See {args.output}.\n")


if __name__ == "__main__":
    main()