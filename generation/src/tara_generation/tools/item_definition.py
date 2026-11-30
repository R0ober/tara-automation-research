from jsonpointer import escape
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any


JsonObject = dict[str, Any]

ID_FIELDS = {
    "functions": "function_id",
    "components": "component_id",
    "connections": "connection_id",
    "interfaces": "interface_id",
    "assets": "asset_id",
    "damage_scenarios": "damage_id",
    "external_actors": "actor_id",
}

LINK_FIELDS = {
    "assets": ("parent_component", "associated_connections", "damage_scenarios"),
    "components": ("interfaces",),
    "connections": ("source_component", "target_component", "adjacent_components", "interface_id"),
    "interfaces": ("connection_id", "endpoints"),
}


def get_item_definition(item_path: Path) -> JsonObject:
    """Loads an item definition from disk.

    Args:
      item_path: Path to a UTF-8 item definition JSON file.

    Returns:
      The complete document, including the item ID at
      `document["item_definition"]["item_id"]`.

    Raises:
      OSError: If the file cannot be read.
      ValueError: If the file is invalid UTF-8 or JSON, or if the document
        lacks a nonblank string item ID.
    """
    return parse_item_definition(item_path.read_bytes())


def parse_item_definition(data: bytes) -> JsonObject:
    """Parses the exact UTF-8 item bytes used to identify a generation run."""
    document = json.loads(data.decode("utf-8"))
    definition = document.get("item_definition") if isinstance(document, dict) else None
    item_id = definition.get("item_id") if isinstance(definition, dict) else None
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValueError("Expected a non-empty item_definition.item_id.")
    return document


def _iter_records(item: JsonObject, kind: str) -> Iterator[tuple[str, JsonObject]]:
    """Iterates over the records in one collection in file order.

    Args:
      item: The complete item definition.
      kind: A collection name from ID_FIELDS.

    Yields:
      Pairs of (JSON Pointer, source record).
    """
    if kind == "damage_scenarios":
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
      item: The complete document returned by get_item_definition().
      kind: One of functions, components, connections, interfaces, assets,
        damage_scenarios, or external_actors.

    Returns:
      A list of summaries with an `id`, a display `name`, and a JSON
      `pointer` to the source record. An empty collection gives an empty list.

    Raises:
      ValueError: If the collection name is unknown.
    """
    if kind not in ID_FIELDS:
        supported = ", ".join(ID_FIELDS)
        raise ValueError(f"Unknown kind {kind!r}. Choose from {supported}.")

    id_field = ID_FIELDS[kind]
    summaries = []
    for pointer, record in _iter_records(item, kind):
        summaries.append(
            {
                "id": record[id_field],
                "name": record.get("name", record.get("description")),
                "pointer": pointer,
            }
        )
    return summaries


def inspect_item_element(item: JsonObject, element_id: str) -> JsonObject:
    """Looks up one element by its exact ID.

    Args:
      item: The complete document returned by get_item_definition().
      element_id: An ID from list_item_elements(), such as `COMP-BPSU`.

    Returns:
      A dictionary with the collection name in `kind`, the source location
      in `pointer`, and the complete element in `record`.

    Raises:
      ValueError: If the ID is missing from the item or matches several records.
    """
    matches = []
    for kind, id_field in ID_FIELDS.items():
        for pointer, record in _iter_records(item, kind):
            if record[id_field] == element_id:
                matches.append({"kind": kind, "pointer": pointer, "record": record})

    if not matches:
        raise ValueError(f"Unknown element ID {element_id!r}.")
    if len(matches) > 1:
        locations = ", ".join(match["pointer"] for match in matches)
        raise ValueError(f"Ambiguous element ID {element_id!r} at {locations}.")
    return matches[0]


def _link_targets(record: JsonObject, field: str, pointer: str) -> Iterator[tuple[str, str]]:
    """Reads the target IDs declared in one link field.

    Args:
      record: The source record that contains the link field.
      field: The name of the link field.
      pointer: The JSON Pointer to the source record.

    Yields:
      Pairs of (target ID, JSON Pointer to that ID).
    """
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
    """Collects the outgoing links declared by one record.

    Args:
      kind: The record's collection name in LINK_FIELDS.
      record: The source record.
      pointer: The JSON Pointer to the source record.

    Yields:
      One link per reference, with its source ID, field, target ID, and
      JSON Pointer to the target ID in the source record.
    """
    source_id = record[ID_FIELDS[kind]]
    for field in LINK_FIELDS[kind]:
        for target_id, target_pointer in _link_targets(record, field, pointer):
            yield {
                "source_id": source_id,
                "field": field,
                "target_id": target_id,
                "pointer": target_pointer,
            }


def get_related_elements(item: JsonObject, element_id: str) -> list[dict[str, str]]:
    """Finds the incoming and outgoing direct links for an element.

    Args:
      item: The complete document returned by get_item_definition().
      element_id: An ID from list_item_elements(), such as `ASSET-03`.

    Returns:
      A list of links with `source_id`, `field`, `target_id`, and a JSON
      `pointer` to the target ID in the source record. An element with no
      declared links gives an empty list.

    Raises:
      ValueError: If the ID is missing from the item or matches several records.
    """
    inspect_item_element(item, element_id)  # Distinguish an unknown ID from an unlinked element.

    related = []
    for kind in LINK_FIELDS:
        for pointer, record in _iter_records(item, kind):
            for link in _links_from(kind, record, pointer):
                if element_id in (link["source_id"], link["target_id"]):
                    related.append(link)
    return related


def matching_field_paths(value: object, path: str, field_token: str) -> list[str]:
    """Finds object fields with the same escaped JSON Pointer token."""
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
