"""Generate trees for all completed threat scenarios in a Stage 2 run."""

import argparse
from pathlib import Path

from langchain_core.language_models import BaseChatModel

from tara_generation import config, files
from tara_generation.attack_path import produce
from tara_generation.threat_scenarios import scenario_store


def run_batch(model: BaseChatModel, item: Path, database: Path, report: Path) -> bool:
    """Writes one complete pass per threat and a report after every attempt."""
    with scenario_store.ScenarioStore.open(database) as store:
        store.check_item_hash(files.sha256_of_file(item))
        threat_ids = store.prepare_attack_trees()
        if not threat_ids:
            raise ValueError("No threat scenarios in the run.")
        files.write_json_atomically(report, store.build_attack_tree_report())
        for threat_id in threat_ids:
            if store.attack_tree_completed(threat_id):
                continue
            try:
                answer = produce.produce_tree(model, item, store, threat_id)
                store.save_attack_tree(threat_id, [node.model_dump() for node in answer.nodes])
                print(f"Completed {threat_id}: {len(answer.nodes)} nodes", flush=True)
            except Exception as error:
                message = f"{type(error).__name__}: {error}"
                store.record_attack_tree_failure(threat_id, message)
                print(f"Failed {threat_id}: {message}", flush=True)
            files.write_json_atomically(report, store.build_attack_tree_report())
        return store.all_attack_trees_completed()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    model = config.create_chat_model(config.ATTACK_PATH_CHAT)
    if not run_batch(model, args.item, args.database, args.output):
        parser.exit(1, f"Some trees failed. See {args.output}.\n")


if __name__ == "__main__":
    main()
