from langchain_core.tools import BaseTool, tool

from tara_generation.tools import item_definition
from tara_generation.tools.item_definition import JsonObject


def build_stage1_tools(item: JsonObject) -> list[BaseTool]:
    """Builds the LangChain inspection tools for one reviewed item.

    Args:
      item: The complete document returned by get_item_definition().

    Returns:
      Three tools that read from this document for the duration of the run.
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
        return item_definition.list_item_elements(item, kind)

    @tool(parse_docstring=True)
    def inspect_item_element(element_id: str) -> JsonObject:
        """Reads the complete source record for one declared element.

        Args:
          element_id: An exact ID returned by list_item_elements.

        Returns:
          The collection name, JSON Pointer, and source record.
        """
        return item_definition.inspect_item_element(item, element_id)

    @tool(parse_docstring=True)
    def get_related_elements(element_id: str) -> list[dict[str, str]]:
        """Finds direct links into and out of one declared element.

        Args:
          element_id: An exact ID returned by list_item_elements.

        Returns:
          Declared links with source IDs, target IDs, fields, and JSON Pointers.
        """
        return item_definition.get_related_elements(item, element_id)

    return [list_item_elements, inspect_item_element, get_related_elements]
