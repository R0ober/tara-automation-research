"""Generate and checkpoint asset candidates for each declared item function."""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

from langchain_core.language_models import BaseChatModel

from tara_generation.agents.stage_1.propose_asset import create_proposal_model, propose_assets
from tara_generation.tools.item_definition import JsonObject, parse_item_definition


def _save(output: Path, inventory: JsonObject, *, create: bool = False) -> None:
    """Publishes a complete snapshot. The initial snapshot requires a new output path."""
    stream = NamedTemporaryFile(dir=output.parent, mode="w", encoding="utf-8", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(inventory, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        if create:
            os.link(temporary, output)
        else:
            temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


def generate_inventory(model: BaseChatModel, item_path: Path, output: Path) -> JsonObject:
    """Runs one independent proposal pass per function and saves each outcome.

    Args:
      model: The chat client used for the run.
      item_path: The reviewed item definition.
      output: A new inventory file in an existing directory.

    Returns:
      The inventory, including failed passes and successful empty lists.

    Raises:
      ValueError: If the input or its declared function IDs are invalid.
      OSError: If the input cannot be read or a snapshot cannot be saved.
    """
    data = item_path.read_bytes()
    item = parse_item_definition(data)
    definition = item["item_definition"]
    functions = definition.get("functions")
    if not isinstance(functions, list) or not functions:
        raise ValueError("Expected a nonempty list of item functions.")
    passes = []
    seen = set()
    for function in functions:
        function_id = function.get("function_id") if isinstance(function, dict) else None
        if not isinstance(function_id, str) or not function_id.strip() or function_id in seen:
            raise ValueError(f"Expected a unique, nonempty function ID, got {function_id!r}.")
        seen.add(function_id)
        passes.append({"function_id": function_id, "status": "pending"})

    inventory = {
        "schema_version": 1,
        "item_id": definition["item_id"],
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "functions": passes,
    }
    _save(output, inventory, create=True)
    for entry in passes:
        function_id = entry["function_id"]
        print(f"Inspecting {function_id}", file=sys.stderr, flush=True)
        try:
            proposal = propose_assets(model, item, function_id)
        except Exception as error:
            # One failed function must not discard the other function results.
            entry.update(status="failed", error=f"{type(error).__name__}: {error}")
        else:
            candidates = [
                {"candidate_id": f"{function_id}:{index}", **candidate}
                for index, candidate in enumerate(proposal["candidates"], start=1)
            ]
            entry.update(status="completed", candidates=candidates)
        _save(output, inventory)
        print(f"{function_id} {entry['status']}", file=sys.stderr, flush=True)
    return inventory


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the asset candidate inventory for one reviewed item.")
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        inventory = generate_inventory(create_proposal_model(), args.item, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Inventory failed: {error}\n")
    if any(entry["status"] == "failed" for entry in inventory["functions"]):
        parser.exit(1, f"Some function passes failed. See {args.output}.\n")


if __name__ == "__main__":
    main()
