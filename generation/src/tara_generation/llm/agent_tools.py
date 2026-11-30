"""The tools the agents can call.

Each tool is a thin wrapper around a plain function, bound to one item or
catalog for the length of a run.

Warning: the model reads each tool's function name and docstring (including
the ``Args:`` section). Editing them changes agent behaviour, and
tests/test_model_surface.py will fail.
"""

from pathlib import Path

from langchain_core.tools import BaseTool, tool

from tara_generation.item import lookup
from tara_generation.item.lookup import JsonObject
from tara_generation.references.iso import search_iso_21434
from tara_generation.references.mitre import search_mitre_attack


def build_item_tools(item: JsonObject) -> list[BaseTool]:
    """Builds the three read-only inspection tools for one item.

    Args:
        item: The item definition, or a filtered view of it. The tools can
            only see what is in this document.

    Returns:
        ``list_item_elements``, ``inspect_item_element`` and ``get_related_elements``.
    """

    @tool(parse_docstring=True)
    def list_item_elements(kind: str) -> list[JsonObject]:
        """Lists the IDs, names, and source pointers in one item collection.

        Args:
          kind: One of functions, components, connections, interfaces, assets,
            damage_scenarios, or external_actors.

        Returns:
          Element summaries in file order.
        """
        return lookup.list_item_elements(item, kind)

    @tool(parse_docstring=True)
    def inspect_item_element(element_id: str) -> JsonObject:
        """Reads the complete source record for one declared element.

        Args:
          element_id: An exact ID returned by list_item_elements.

        Returns:
          The collection name, JSON Pointer, and source record.
        """
        return lookup.inspect_item_element(item, element_id)

    @tool(parse_docstring=True)
    def get_related_elements(element_id: str) -> list[dict[str, str]]:
        """Finds direct links into and out of one declared element.

        Args:
          element_id: An exact ID returned by list_item_elements.

        Returns:
          Declared links with source IDs, target IDs, fields, and JSON Pointers.
        """
        return lookup.get_related_elements(item, element_id)

    return [list_item_elements, inspect_item_element, get_related_elements]


def build_reference_tools(*, mitre_db: Path | None = None, iso_db: Path | None = None) -> list[BaseTool]:
    """Builds one lookup tool for each reference catalog that is supplied.

    Args:
        mitre_db: The MITRE ATT&CK catalog built by scripts/seed_mitre_db.py.
        iso_db: The ISO/SAE 21434 index built by scripts/seed_iso_db.py.
            The Minerva pipeline does not pass this yet.
    """
    tools = []
    if mitre_db is not None:

        @tool
        def lookup_mitre(keyword: str) -> list[dict]:
            """Find reference technique IDs and names for classification."""
            rows = search_mitre_attack(keyword, limit=5, db_path=mitre_db)
            return [{key: row[key] for key in ("attack_id", "domain", "name")} for row in rows]

        tools.append(lookup_mitre)

    if iso_db is not None:

        @tool
        def lookup_iso(question: str) -> str:
            """Retrieve indexed standard excerpts and their page numbers."""
            return search_iso_21434(question, db_path=iso_db)

        tools.append(lookup_iso)

    return tools
