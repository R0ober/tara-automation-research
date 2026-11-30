"""LangChain tools for threat scenario identification."""

from pathlib import Path

from langchain_core.tools import BaseTool, tool

from tara_generation.agents.stage_1.tools import build_stage1_tools
from tara_generation.tools.iso import search_local_iso_database
from tara_generation.tools.item_definition import JsonObject
from tara_generation.tools.mitre import search_mitre_attack


def build_stage2_tools(
    item: JsonObject, *, mitre_db: Path | None = None, iso_db: Path | None = None
) -> list[BaseTool]:
    """Builds the architecture inspection and reference lookup tools for one run.

    Args:
        item: The item definition for the assigned asset.
        mitre_db: Optional path to the ATT&CK catalog.
        iso_db: Optional path to the indexed ISO standard.

    Returns:
        The inspection tools and one lookup tool for each supplied catalog.
    """
    tools = build_stage1_tools(item)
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
            return search_local_iso_database(question, db_path=iso_db)

        tools.append(lookup_iso)

    return tools
