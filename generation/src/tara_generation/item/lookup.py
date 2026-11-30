"""Read-only lookups in an item definition.

An item definition is a JSON document with these collections:

    /item_definition/functions        function_id
    /components                       component_id
    /connections                      connection_id
    /interfaces                       interface_id
    /assets                           asset_id
    /assets/<n>/damage_scenarios      damage_id
    /external_actors                  actor_id

Every lookup returns a JSON Pointer to where the record lives, so the model
can cite exact fields. The agent tools in ``llm/agent_tools.py`` are thin
wrappers around these functions.
"""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from jsonpointer import escape

from tara_generation.errors import ElementLookupError, InvalidInputError

JsonObject = dict[str, Any]

# The field that holds each record's ID, per collection.
ID_FIELDS = {
    "functions": "function_id",
    "components": "component_id",
    "connections": "connection_id",
    "interfaces": "interface_id",
    "assets": "asset_id",
    "damage_scenarios": "damage_id",
    "external_actors": "actor_id",
}

# The fields that refer to other records, per collection.
LINK_FIELDS = {
    "assets": ("parent_component", "associated_connections", "damage_scenarios"),
    "components": ("interfaces",),
    "connections": ("source_component", "target_component", "adjacent_components", "interface_id"),
    "interfaces": ("connection_id", "endpoints"),
}


def load_item_definition(item_path: Path) -> JsonObject:
    """Loads and checks an item definition file.

    Raises:
        OSError: If the file cannot be read.
        ValueError: If the file is not UTF-8 JSON, or has no item ID.
    """
    return parse_item_definition(item_path.read_bytes())


def parse_item_definition(data: bytes) -> JsonObject:
    """Parses item definition bytes and checks that it has an item ID.

    We keep the exact bytes elsewhere, because their SHA-256 identifies the run.
    """
    document = json.loads(data.decode("utf-8"))
    definition = document.get("item_definition") if isinstance(document, dict) else None
    item_id = definition.get("item_id") if isinstance(definition, dict) else None
    if not isinstance(item_id, str) or not item_id.strip():
        raise InvalidInputError("Expected a non-empty item_definition.item_id.")
    return document


def _iter_records(item: JsonObject, kind: str) -> Iterator[tuple[str, JsonObject]]:
    """Yields ``(json_pointer, record)`` for each record of one kind, in file order."""
    if kind == "damage_scenarios":
        # Damage scenarios are nested inside their asset.
        for asset_index, asset in enumerate(item.get("assets", [])):
            for index, scenario in enumerate(asset.get("damage_scenarios", [])):
                yield f"/assets/{asset_index}/damage_scenarios/{index}", scenario
        return

    if kind == "functions":
        records = item["item_definition"].get("functions", [])
        collection_pointer = "/item_definition/functions"
    else:
        records = item.get(kind, [])
        collection_pointer = f"/{kind}"

    for index, record in enumerate(records):
        yield f"{collection_pointer}/{index}", record


def list_item_elements(item: JsonObject, kind: str) -> list[JsonObject]:
    """Lists the elements of one collection in file order.

    Args:
        item: The item definition.
        kind: A collection name from ``ID_FIELDS``.

    Returns:
        One ``{"id", "name", "pointer"}`` summary per element. An empty
        collection gives an empty list.

    Raises:
        ElementLookupError: If ``kind`` is not a known collection.
    """
    if kind not in ID_FIELDS:
        supported = ", ".join(ID_FIELDS)
        raise ElementLookupError(f"Unknown kind {kind!r}. Choose from {supported}.")

    id_field = ID_FIELDS[kind]
    return [
        {"id": record[id_field], "name": record.get("name", record.get("description")), "pointer": pointer}
        for pointer, record in _iter_records(item, kind)
    ]


def inspect_item_element(item: JsonObject, element_id: str) -> JsonObject:
    """Finds one element by its exact ID, in any collection.

    Returns:
        ``{"kind": collection, "pointer": json_pointer, "record": full_record}``.

    Raises:
        ElementLookupError: If no record or more than one record has this ID.
    """
    matches = []
    for kind, id_field in ID_FIELDS.items():
        for pointer, record in _iter_records(item, kind):
            if record[id_field] == element_id:
                matches.append({"kind": kind, "pointer": pointer, "record": record})

    if not matches:
        raise ElementLookupError(f"Unknown element ID {element_id!r}.")
    if len(matches) > 1:
        locations = ", ".join(match["pointer"] for match in matches)
        raise ElementLookupError(f"Ambiguous element ID {element_id!r} at {locations}.")
    return matches[0]


def _link_targets(record: JsonObject, field: str, pointer: str) -> Iterator[tuple[str, str]]:
    """Yields ``(target_id, pointer_to_that_id)`` for one link field of a record."""
    field_pointer = f"{pointer}/{field}"

    if field == "damage_scenarios":
        # An asset contains its damage records. Point to the ID inside each record.
        for index, scenario in enumerate(record.get(field, [])):
            yield scenario["damage_id"], f"{field_pointer}/{index}/damage_id"
        return

    value = record.get(field)
    if isinstance(value, list):
        for index, target_id in enumerate(value):
            yield target_id, f"{field_pointer}/{index}"
    elif isinstance(value, str):
        yield value, field_pointer


def _links_from(kind: str, record: JsonObject, pointer: str) -> Iterator[dict[str, str]]:
    """Yields every outgoing link declared by one record."""
    source_id = record[ID_FIELDS[kind]]
    for field in LINK_FIELDS[kind]:
        for target_id, target_pointer in _link_targets(record, field, pointer):
            yield {"source_id": source_id, "field": field, "target_id": target_id, "pointer": target_pointer}


def get_related_elements(item: JsonObject, element_id: str) -> list[dict[str, str]]:
    """Finds the direct links into and out of one element.

    Returns:
        Links with ``source_id``, ``field``, ``target_id`` and a JSON
        ``pointer`` to the target ID. An element without links gives ``[]``.

    Raises:
        ElementLookupError: If the ID is unknown or ambiguous.
    """
    inspect_item_element(item, element_id)  # Tell an unknown ID apart from an unlinked element.

    related = []
    for kind in LINK_FIELDS:
        for pointer, record in _iter_records(item, kind):
            for link in _links_from(kind, record, pointer):
                if element_id in (link["source_id"], link["target_id"]):
                    related.append(link)
    return related


def matching_field_paths(value: object, path: str, field_token: str) -> list[str]:
    """Finds every field named ``field_token`` below ``value``.

    Used to suggest the right pointer when the model cites a field at the wrong
    place, for example ``hosted_software/0/x`` when ``x`` is in ``hosted_software/1``.

    Args:
        value: The record (or part of it) to search.
        path: The JSON Pointer of ``value``.
        field_token: The last token of the rejected pointer, already escaped.

    Returns:
        JSON Pointers to the matching fields, in document order.
    """
    matches = []
    if isinstance(value, dict):
        for key, child in value.items():
            token = escape(key)
            child_path = f"{path}/{token}"
            if token == field_token:
                matches.append(child_path)
            matches.extend(matching_field_paths(child, child_path, field_token))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            matches.extend(matching_field_paths(child, f"{path}/{index}", field_token))
    return matches
