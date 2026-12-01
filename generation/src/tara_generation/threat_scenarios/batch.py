"""Run the threat scenario pass for every unfinished asset, and export the results.

Output folder:
    scenarios.db           the run database (see scenario_store.py); also the checkpoint
    threat-scenarios.json  a readable export, rewritten after every asset

A new run creates the database from the Stage 1 files. A resumed run
(``--resume-from``) starts from a copy of an earlier ``scenarios.db`` and only
runs the assets that did not complete. Each asset gets one attempt per run.

Minerva runs this as the "scenarios" job (see experiments/demo/pipeline/job.sh).
"""

import argparse
from pathlib import Path

from langchain_core.language_models import BaseChatModel

from tara_generation import config, files
from tara_generation.threat_scenarios import asset_pass, prepare, scenario_store

DATABASE_NAME = "scenarios.db"
REPORT_NAME = "threat-scenarios.json"


def run_batch(
    model: BaseChatModel,
    item: Path,
    inventory: Path,
    output: Path,
    mitre_db: Path,
    *,
    resume_from: Path | None = None,
) -> bool:
    """Runs one attempt for each unfinished asset.

    Args:
        model: The chat model.
        item: The item definition.
        inventory: The consolidated inventory.
        output: An existing, empty folder for the database and report.
        mitre_db: The MITRE ATT&CK catalog.
        resume_from: An earlier run's scenarios.db to continue from.

    Returns:
        True if every asset is now completed.
    """
    database = output / DATABASE_NAME
    report = output / REPORT_NAME

    if resume_from is None:
        prepare.prepare_database(item, inventory, database)
    else:
        scenario_store.ScenarioStore.copy_checkpoint(
            resume_from, database, files.sha256_of_file(item), files.sha256_of_file(inventory)
        )

    with scenario_store.ScenarioStore.open(database) as store:
        store.start_new_run()
        unfinished = store.unfinished_assets()
        files.write_json_atomically(report, store.build_report())

        for asset_id, previous_error in unfinished:
            attempt = store.start_attempt(asset_id)
            print(f"Processing {asset_id}, attempt {attempt}", flush=True)
            try:
                count = asset_pass.run_asset_pass(
                    model, item, store, asset_id, mitre_db=mitre_db, previous_error=previous_error
                )
            except Exception as error:
                # Record the failure and carry on with the next asset.
                message = f"{type(error).__name__}: {error}"
                store.record_failure(asset_id, attempt, message)
                print(f"Failed {asset_id}: {message}", flush=True)
            else:
                store.record_success(asset_id, attempt)
                print(f"Completed {asset_id}: {count} scenarios", flush=True)
            files.write_json_atomically(report, store.build_report())

        return store.all_assets_completed()


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate threat scenarios for every asset in an inventory.")
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mitre-db", type=Path, required=True)
    parser.add_argument("--resume-from", type=Path, help="Previous Stage 2 checkpoint to copy.")
    args = parser.parse_args()
    model = config.create_chat_model(config.THREAT_SCENARIO_CHAT)
    if not run_batch(model, args.item, args.inventory, args.output_dir, args.mitre_db, resume_from=args.resume_from):
        parser.exit(1, f"Some assets failed. See {REPORT_NAME}.\n")


if __name__ == "__main__":
    main()
