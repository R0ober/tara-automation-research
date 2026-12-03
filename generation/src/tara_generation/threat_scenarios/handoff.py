"""Prepare the Stage 2 results for the next stage."""

import argparse
import sqlite3
from pathlib import Path

from tara_generation import files
from tara_generation.item import lookup
from tara_generation.threat_scenarios.scenario_store import ScenarioStore


def prepare_handoff(item_path: Path, stage2_db: Path, output: Path) -> None:
    """Writes a verified snapshot of the completed run for the reviewed item."""
    data = item_path.read_bytes()
    item = lookup.parse_item_definition(data)
    ScenarioStore.export_completed_run(
        stage2_db, output, item_id=item["item_definition"]["item_id"], item_sha256=files.sha256_hex(data)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--stage2-db", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        prepare_handoff(args.item, args.stage2_db, args.output)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Stage 2 handoff failed: {error}\n")
    print(f"Prepared {args.output}")


if __name__ == "__main__":
    main()
