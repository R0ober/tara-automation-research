"""Run the threat scenario pass for a single asset, for debugging.

The database must already exist (see prepare.py), and the asset must not be
completed yet. Unlike batch.py, this records no attempt history.

    python -m tara_generation.threat_scenarios.run_one_asset \\
        --item item.json --database scenarios.db --asset-id "<asset id>" --mitre-db data/mitre_attack.db
"""

import argparse
import sqlite3
from pathlib import Path

from tara_generation.config import THREAT_SCENARIO_CHAT, create_chat_model
from tara_generation.threat_scenarios.asset_pass import run_asset_pass
from tara_generation.threat_scenarios.store import ScenarioStore


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--asset-id", required=True)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--mitre-db", type=Path)
    parser.add_argument("--iso-db", type=Path)
    args = parser.parse_args()
    try:
        model = create_chat_model(THREAT_SCENARIO_CHAT)
        with ScenarioStore.open(args.database) as store:
            count = run_asset_pass(
                model, args.item, store, args.asset_id, mitre_db=args.mitre_db, iso_db=args.iso_db
            )
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"Asset pass failed: {error}\n")
    print(f"Saved {count} scenarios for {args.asset_id}")


if __name__ == "__main__":
    main()
