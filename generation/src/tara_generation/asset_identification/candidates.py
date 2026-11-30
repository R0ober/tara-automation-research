"""Build the candidate inventory: one asset proposal pass per item function.

Output: ``asset-candidates.json``. The file is rewritten after every function,
so a crash keeps the finished passes. Each function entry has a status:

    pending    not run yet
    completed  ran; "candidates" holds its (possibly empty) list
    failed     raised an error; "error" says which

One failed function does not stop the others. The job exits with status 1 if
any function failed.

Minerva runs this as the "inventory" job (see experiments/demo/pipeline/job.sh).
"""

import argparse
import sys
from pathlib import Path

from langchain_core.language_models import BaseChatModel

from tara_generation.asset_identification.propose import propose_assets
from tara_generation.config import ASSET_IDENTIFICATION_CHAT, create_chat_model
from tara_generation.errors import InvalidInputError
from tara_generation.files import sha256_hex, write_json_atomically
from tara_generation.item.lookup import JsonObject, parse_item_definition


def declared_function_ids(item: JsonObject) -> list[str]:
    """Returns the item's function IDs in file order.

    Raises:
        InvalidInputError: If there are no functions, or an ID is blank or repeated.
    """
    functions = item["item_definition"].get("functions")
    if not isinstance(functions, list) or not functions:
        raise InvalidInputError("Expected a nonempty list of item functions.")

    function_ids: list[str] = []
    for function in functions:
        function_id = function.get("function_id") if isinstance(function, dict) else None
        if not isinstance(function_id, str) or not function_id.strip() or function_id in function_ids:
            raise InvalidInputError(f"Expected a unique, nonempty function ID, got {function_id!r}.")
        function_ids.append(function_id)
    return function_ids


def generate_candidate_inventory(model: BaseChatModel, item_path: Path, output: Path) -> JsonObject:
    """Runs one proposal pass per function and saves the inventory after each one.

    Args:
        model: The chat model.
        item_path: The reviewed item definition.
        output: Where to write the inventory. Must not exist yet.

    Returns:
        The final inventory, including failed passes.

    Raises:
        InvalidInputError: If the item or its function IDs are invalid.
        OSError: If the item cannot be read or the inventory cannot be saved.
        FileExistsError: If ``output`` already exists.
    """
    item_bytes = item_path.read_bytes()
    item = parse_item_definition(item_bytes)
    function_passes = [
        {"function_id": function_id, "status": "pending"} for function_id in declared_function_ids(item)
    ]
    inventory = {
        "schema_version": 1,
        "item_id": item["item_definition"]["item_id"],
        "input_sha256": sha256_hex(item_bytes),
        "functions": function_passes,
    }
    write_json_atomically(output, inventory, must_not_exist=True)

    for entry in function_passes:
        function_id = entry["function_id"]
        print(f"Inspecting {function_id}", file=sys.stderr, flush=True)
        try:
            proposal = propose_assets(model, item, function_id)
        except Exception as error:
            # Record the failure and carry on, so one bad function does not
            # throw away the results of the others.
            entry.update(status="failed", error=f"{type(error).__name__}: {error}")
        else:
            candidates = [
                {"candidate_id": f"{function_id}:{number}", **candidate}
                for number, candidate in enumerate(proposal["candidates"], start=1)
            ]
            entry.update(status="completed", candidates=candidates)
        write_json_atomically(output, inventory)
        print(f"{function_id} {entry['status']}", file=sys.stderr, flush=True)
    return inventory


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the asset candidate inventory for one reviewed item.")
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        inventory = generate_candidate_inventory(create_chat_model(ASSET_IDENTIFICATION_CHAT), args.item, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Inventory failed: {error}\n")
    if any(entry["status"] == "failed" for entry in inventory["functions"]):
        parser.exit(1, f"Some function passes failed. See {args.output}.\n")


if __name__ == "__main__":
    main()
