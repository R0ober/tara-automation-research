import json
from pathlib import Path


def get_item_definition(item_path: Path):
    with item_path.open(encoding="utf-8") as item_file:
        document = json.load(item_file)
    definition = document.get("item_definition") if isinstance(document, dict) else None
    item_id = definition.get("item_id") if isinstance(definition, dict) else None
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValueError("Expected a non-empty item_definition.item_id.")
    return document
