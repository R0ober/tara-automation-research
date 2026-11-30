import argparse
import json
import os
import sqlite3
from pathlib import Path
from typing import Annotated

from langchain.agents import create_agent
from langchain_core.language_models import BaseChatModel
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.errors import GraphRecursionError
from pydantic import Field

from tara_generation.agents.iso_helper import query_iso_expert
from tara_generation.agents.stage_1.middleware import log_model_decision, log_tool_result
from tara_generation.model_client import read_model_settings
from tara_generation.tools.item_definition import JsonObject, get_item_definition as load_item_definition
from tara_generation.tools.mitre import search_mitre_attack as query_mitre
from tara_generation.tools.scenarios import TARADB_PATH, create_database, save_threat_scenario_to_db as save_scenario
from tara_generation.agents.stage_2.agent_tools import build_stage2_tools


TASK_PROMPT = """
You are the Stage 2 TARA Agent specializing in ISO/SAE 21434 Threat Analysis and Risk Assessment.
Your task is MANDATORY data generation across the target system:
1. First, call 'get_item_definition' to load the complete system architecture and item definition JSON.
2. Analyze all components, assets, and interfaces defined in the architecture. For this step, you also have access to the local MITRE ATT&CK database. You can call 'search_mitre_attack' for relevant threat techniques for each component or interface you analyze.
3. For each asset and threat identified, you MUST call the tool 'save_threat_scenario_to_db' to persist the structured relational data directly into the database. 

When calling 'save_threat_scenario_to_db', you must provide the following generalized arguments:
- component_id: Unique identifier of the component (e.g., COMP-VDCM)
- component_name: Name of the component
- trust_zone: Trust zone where the component resides
- asil_level: Safety integrity level (e.g., ASIL-D)
- interfaces: List of interface IDs belonging to this component
- asset_id: Unique identifier of the asset (e.g., ASSET-BRK-01)
- asset_name: Name or description of the asset being targeted
- cybersecurity_property: One of ['Confidentiality', 'Integrity', 'Availability']
- damage_scenario: Adverse vehicle-level consequence resulting from compromise
- safety_impact: Safety impact rating ['Severe', 'Major', 'Moderate', 'Negligible']
- operational_impact: Operational impact rating description
- threat_id: Unique threat scenario ID (e.g., TS-BRK-01)
- threat_description: Detailed description of the threat scenario
- root_cause: Underlying system flaw, missing control, or vulnerability root cause

4. Do NOT just output a text summary. You must systematically execute the 'save_threat_scenario_to_db' tool for every threat scenario you discover across all components.
5. Whenever you are unsure about impact rating criteria, damage scenario definitions, or compliance requirements, you MUST use the `consult_iso_expert` tool to look up official rules from the standard before making a final rating.
"""


def run_stage2_agent(*, item_definition: JsonObject, client: BaseChatModel, model_name: str, db_path: str = TARADB_PATH, first_scenario_db: Path | None = None) -> None:
    """Executes the Stage 2 TARA Agent workflow using the LangChain agent framework."""
    print("Stage 2 Agent: Threat Scenario & Impact Rating started...\n")

    tools = build_stage2_tools(item_definition, client, model_name, db_path)
    serde = JsonPlusSerializer()
    
    agent = create_agent(
        client,
        tools=tools,
        middleware=[log_model_decision, log_tool_result],
        checkpointer=InMemorySaver(serde=serde),
    )

    config = {"configurable": {"thread_id": "stage_2_workflow"}, "recursion_limit": 30}
    
    try:
        result = agent.invoke(
            {
                "messages": [
                    {"role": "system", "content": TASK_PROMPT},
                    {"role": "user", "content": "Load the item definition, analyze threats, and populate the database."}
                ]
            },
            config=config,
        )
        print("\nStage 2 Agent Completed Execution!")
        messages = result.get("messages", [])
        if messages:
            print(messages[-1].content)
    except GraphRecursionError as error:
        raise RuntimeError(f"Stage 2 agent exceeded maximum recursion limit: {error}") from error


def create_agent_model() -> tuple[ChatOpenAI, str]:
    """Builds the configured chat client and returns the model name."""
    base_url, model_name = read_model_settings()
    client = ChatOpenAI(
        model=model_name,
        base_url=base_url,
        api_key=os.environ.get("OPENAI_API_KEY") or "unused",
        temperature=0.1,
        timeout=720,
        max_retries=0,
    )
    return client, model_name


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Stage 2 on an item definition using LangChain.")
    parser.add_argument("--item", required=True, type=Path, help="Item definition JSON file.")
    parser.add_argument("--first-scenario-db", type=Path,
                        help="Create a new SQLite file and stop after the first committed scenario.")
    parser.add_argument("--asset-id", help="Run one asset from a prepared Stage 2 database.")
    parser.add_argument("--database", type=Path, help="Prepared run database for the asset pass.")
    parser.add_argument("--mitre-db", type=Path)
    parser.add_argument("--iso-db", type=Path)
    args = parser.parse_args()
    if args.asset_id or args.database or args.mitre_db or args.iso_db:
        if not args.asset_id or not args.database or args.first_scenario_db:
            parser.error("Use --asset-id and --database together for the prepared asset pass.")
        from tara_generation.agents.stage_2.asset_pass import run_asset_pass

        try:
            model, _ = create_agent_model()
            count = run_asset_pass(model, args.item, args.database, args.asset_id,
                                   mitre_db=args.mitre_db, iso_db=args.iso_db)
        except (ValueError, OSError, sqlite3.Error) as error:
            parser.exit(1, f"Asset pass failed: {error}\n")
        print(f"Saved {count} scenarios for {args.asset_id}")
        return

    try:
        item_definition = load_item_definition(args.item)
    except (OSError, ValueError) as error:
        parser.error(f"Could not read {args.item}: {error}")

    try:
        client, model_name = create_agent_model()
    except ValueError as error:
        parser.error(str(error))

    db_path = TARADB_PATH
    if args.first_scenario_db is not None:
        try:
            args.first_scenario_db.touch(exist_ok=False)
            create_database(args.first_scenario_db)
            db_path = str(args.first_scenario_db)
        except (OSError, sqlite3.Error) as error:
            parser.exit(1, f"Could not create {args.first_scenario_db}: {error}\n")

    try:
        run_stage2_agent(
            item_definition=item_definition,
            client=client,
            model_name=model_name,
            db_path=db_path,
            first_scenario_db=args.first_scenario_db,
        )
    except RuntimeError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()