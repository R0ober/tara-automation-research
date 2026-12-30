"""Create a fresh Stage 2 database from the Stage 1 files.

Before anything is written, this checks that the consolidated inventory
belongs to the item (same item ID and SHA-256), that every requirement names
a declared function, and that every citation is valid.
"""

import argparse
import sqlite3
from pathlib import Path

from tara_generation import contracts, errors, files
from tara_generation.item import citations, lookup
from tara_generation.threat_scenarios import scenario_store


def prepare_database(item_path: Path, inventory_path: Path, output: Path) -> None:
    """Checks the Stage 1 files and creates ``scenarios.db`` from them.

    Args:
        item_path: The exact item definition reviewed for Stage 1.
        inventory_path: The consolidated Stage 1 output.
        output: A new SQLite path in an existing directory.

    Raises:
        InvalidInputError: The inventory does not belong to the item, or names
            an unknown function.
        InvalidCitationError: A requirement cites something that does not exist.
        FileExistsError: ``output`` already exists.
    """
    item_bytes = item_path.read_bytes()
    item = lookup.parse_item_definition(item_bytes)
    inventory_bytes = inventory_path.read_bytes()
    inventory = contracts.ConsolidatedInventory.model_validate_json(inventory_bytes)

    check_inventory_matches_item(inventory, item, files.sha256_hex(item_bytes))

    scenario_store.ScenarioStore.create(
        output,
        scenario_store.RunInputs(
            item_id=inventory.item_id,
            input_sha256=inventory.input_sha256,
            consolidated_inventory_sha256=files.sha256_hex(inventory_bytes),
            candidate_inventory_sha256=inventory.candidate_inventory_sha256,
            review_status=inventory.review_status,
        ),
        damage_scenarios=damage_scenarios_in(item),
        assets=inventory.assets,
    )


def check_inventory_matches_item(
    inventory: contracts.ConsolidatedInventory, item: lookup.JsonObject, item_sha256: str
) -> None:
    """Raises if the inventory was not built from this item or cites missing records."""
    definition = item["item_definition"]
    if inventory.item_id != definition["item_id"] or inventory.input_sha256 != item_sha256:
        raise errors.InvalidInputError("Inventory item ID or SHA-256 does not match the item definition.")

    function_ids = {function["function_id"] for function in definition["functions"]}
    for asset in inventory.assets:
        for requirement in asset.requirements:
            if requirement.function_id not in function_ids:
                raise errors.InvalidInputError(
                    f"Unknown function {requirement.function_id} in {requirement.source_candidate_id}"
                )
            for citation in requirement.evidence:
                problem = citations.find_citation_problem(item, citation)
                if problem is citations.CitationProblem.OUTSIDE_RECORD:
                    raise errors.InvalidCitationError(f"Citation outside {citation.element_id}: {citation.pointer}")
                if problem is citations.CitationProblem.FIELD_NOT_FOUND:
                    raise errors.InvalidCitationError(f"Unknown evidence pointer: {citation.pointer}")


def damage_scenarios_in(item: lookup.JsonObject) -> list[scenario_store.DamageScenario]:
    """Lists the damage scenarios written under the item's assets, with their pointers."""
    return [
        scenario_store.DamageScenario(
            damage_id=scenario["damage_id"],
            source_asset_id=asset["asset_id"],
            description=scenario["description"],
            pointer=f"/assets/{asset_index}/damage_scenarios/{index}",
        )
        for asset_index, asset in enumerate(item.get("assets", []))
        for index, scenario in enumerate(asset.get("damage_scenarios", []))
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a Stage 2 database from the Stage 1 files.")
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        prepare_database(args.item, args.inventory, args.output)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Stage 2 preparation failed: {error}\n")
    print(f"Prepared {args.output}")


if __name__ == "__main__":
    main()
