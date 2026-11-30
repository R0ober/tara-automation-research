from langchain_core.tools import BaseTool, tool
from langchain_protocol import Annotated
from pydantic import Field

from generation.src.tara_generation.agents.iso_helper import query_iso_expert
from tara_generation.tools import item_definition
from tara_generation.tools.item_definition import JsonObject
from tara_generation.tools.item_definition import JsonObject, get_item_definition as load_item_definition
from tara_generation.tools.mitre import search_mitre_attack as query_mitre
from tara_generation.tools.scenarios import TARADB_PATH, create_database, save_threat_scenario_to_db as save_scenario



def build_stage2_tools(item: JsonObject, client: BaseChatModel, model_name: str, db_path: str):
    """Builds the decorated tools for the Stage 2 agent."""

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


    @tool
    def search_mitre_attack(keyword: Annotated[str, Field(description="Keyword to search in MITRE ATT&CK database")]) -> list[dict]:
        """Searches the local MITRE ATT&CK database for relevant threat techniques.
        
        Args:
            keyword (str): The search term to look for in the MITRE ATT&CK database
            limit (int): The maximum number of results to return. Default is 5.
            
        Returns:
            List[dict]: A list of dictionaries, each containing details of a matching technique.
        
        """
        print(f"Searching MITRE ATT&CK for keyword: {keyword}")
        return query_mitre(keyword, limit=5)

    @tool
    def save_threat_scenario_to_db(
        component_id: str,
        component_name: str,
        trust_zone: str,
        asil_level: str,
        interfaces: list[str],
        asset_id: str,
        asset_name: str,
        cybersecurity_property: str,
        damage_scenario: str,
        safety_impact: str,
        operational_impact: str,
        threat_id: str,
        threat_description: str,
        root_cause: str,
    ) -> dict:
        """Persists structured threat scenario and asset data directly into tara_scenarios.db.
        
        Args:
            component_id (str): Unique identifier of the component (e.g., COMP-VDCM
            component_name (str): Name of the component
            trust_zone (str): Trust zone where the component resides   
            asil_level (str): Safety integrity level (e.g., ASIL-D)
            interfaces (list[str]): List of interface IDs belonging to this component
            asset_id (str): Unique identifier of the asset (e.g., ASSET-BRK-01)
            asset_name (str): Name or description of the asset being targeted
            cybersecurity_property (str): One of ['Confidentiality', 'Integrity', 'Availability']
            damage_scenario (str): Adverse vehicle-level consequence resulting from compromise
            safety_impact (str): Safety impact rating ['Severe', 'Major', 'Moderate', 'Negligible']
            operational_impact (str): Operational impact rating description
            threat_id (str): Unique threat scenario ID (e.g., TS-BRK-01)
            threat_description (str): Detailed description of the threat scenario
            root_cause (str): Underlying system flaw, missing control, or vulnerability root cause
            
        Returns:
            dict: A dictionary indicating the success of the database operation.
            
        """
        return save_scenario(
            db_path=db_path,
            component_id=component_id,
            component_name=component_name,
            trust_zone=trust_zone,
            asil_level=asil_level,
            interfaces=interfaces,
            asset_id=asset_id,
            asset_name=asset_name,
            cybersecurity_property=cybersecurity_property,
            damage_scenario=damage_scenario,
            safety_impact=safety_impact,
            operational_impact=operational_impact,
            threat_id=threat_id,
            threat_description=threat_description,
            root_cause=root_cause,
        )


    return [list_item_elements, inspect_item_element, get_related_elements, search_mitre_attack, save_threat_scenario_to_db]
