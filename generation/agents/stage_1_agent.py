# agents/stage1_agent.py
import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from tools.stageOneTools.stage_1_tools import stage1_tools
from tools.stageOneTools.tool_dispatcher import TARADB_PATH, get_item_definition, save_threat_scenario_to_db
from databases.Seed_TARA_db import create_database
from APIcaller import search_mitre_attack
from agents.iso_helper_agent import query_iso_expert
from agents.model_client import create_client, read_model_settings

def execute_tool(name, args, *, item_definition, client, model, db_path=TARADB_PATH):
    if name == "get_item_definition":
        return item_definition
    elif name == "search_mitre_attack":
        print(f"Searching MITRE ATT&CK for keyword: {args.get('keyword', '')}")
        return search_mitre_attack(args.get("keyword", ""), limit=5)
    elif name == "save_threat_scenario_to_db":
        return save_threat_scenario_to_db(db_path=db_path, **args)
    elif name == "consult_iso_expert":
        return query_iso_expert(args.get("question", ""), client=client, model=model)
    else:
        return {"error": f"Unknown tool: {name}"}

def run_stage1_agent(*, item_definition, client, model, first_scenario_db=None):
    system_prompt = """
You are the Stage 1 TARA Agent specializing in ISO/SAE 21434 Threat Analysis and Risk Assessment.
Your task is MANDATORY data generation across the target system:
1. First, call 'get_item_definition' to load the complete system architecture and item definition JSON.
2. Analyze all components, assets, and interfaces defined in the architecture. For this step, you also have access to the local MITRE ATT&CK database. You can call 'search_mitre_attack' for relevant threat techniques for each component or interface you analyze.
3. For each asset and threat identified, you MUST call the tool 'save_threat_scenario_to_db' to persist the structured relational data directly into 'tara_scenarios.db'. 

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
5. Whenever you are unsure about impact rating criteria (safety, financial, operational, privacy), damage scenario definitions, or compliance requirements, you MUST use the `consult_iso_expert` tool to look up official rules from the standard before making a final rating.
"""

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": "Load the item definition, analyze the threats, and call 'save_threat_scenario_to_db' for each threat scenario to populate the database."}
    ]

    print("Stage 1 Agent: Threat Scenario & Impact Rating started...\n")
    
    turn_count = 0
    max_turns = 15 

    while turn_count < max_turns:
        turn_count += 1
        available_tools = stage1_tools

        if turn_count == 1:
            current_tool_choice = {"type": "function", "function": {"name": "get_item_definition"}}
        elif turn_count == 2 and first_scenario_db is not None:
            available_tools = [tool for tool in stage1_tools if tool["function"]["name"] == "save_threat_scenario_to_db"]
            current_tool_choice = "required"
        elif turn_count < max_turns - 1:
            current_tool_choice = "required"
        else:
            current_tool_choice = "auto"

        response = client.chat.completions.create(
            model=model,
            messages=messages,
            tools=available_tools,
            tool_choice=current_tool_choice,

        )
        
        msg = response.choices[0].message
        messages.append(msg)

        if first_scenario_db is not None and turn_count == 1:
            calls = msg.tool_calls or []
            if len(calls) != 1 or calls[0].function.name != "get_item_definition":
                raise RuntimeError(f"Expected the item reader on turn one. Model reply: {msg.model_dump_json()}")

        if msg.tool_calls:
            for tool_call in msg.tool_calls:
                fn_name = tool_call.function.name
                print(f"[Tool Call]: {fn_name}")
                try:
                    fn_args = json.loads(tool_call.function.arguments)
                    if not isinstance(fn_args, dict):
                        raise ValueError("Expected a JSON object of tool arguments.")
                    if fn_name == "get_item_definition" and fn_args:
                        raise ValueError("get_item_definition takes no arguments.")
                    result = execute_tool(fn_name, fn_args, item_definition=item_definition, client=client,
                                          model=model, db_path=first_scenario_db or TARADB_PATH)
                except (TypeError, ValueError) as error:
                    if first_scenario_db is not None and turn_count == 1:
                        raise RuntimeError(f"Item reader failed: {error}") from error
                    result = {"error": f"Invalid arguments for {fn_name}: {error}"}
                print(f"[Tool Result]: {result}\n")
                if (first_scenario_db is not None and fn_name == "save_threat_scenario_to_db"
                        and result.get("status") == "success"):
                    return
                
                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": json.dumps(result)
                })
        else:
            print(msg.content)
            break

    if first_scenario_db is not None:
        raise RuntimeError(f"Stage 1 ended after {turn_count} turns without saving a scenario.")

def main():
    parser = argparse.ArgumentParser(description="Run Stage 1 on an item definition.")
    parser.add_argument("--item", required=True, type=Path, help="Item definition JSON file.")
    parser.add_argument("--first-scenario-db", type=Path,
                        help="Create a new SQLite file and stop after the first committed scenario.")
    args = parser.parse_args()
    try:
        item_definition = get_item_definition(args.item)
    except (OSError, ValueError) as error:
        parser.error(f"Could not read {args.item}: {error}")
    try:
        base_url, model = read_model_settings()
    except ValueError as error:
        parser.error(str(error))
    try:
        client = create_client(base_url)
    except ModuleNotFoundError as error:
        if error.name != "openai":
            raise
        parser.exit(1, "Install the openai package to run Stage 1.\n")
    if args.first_scenario_db is not None:
        try:
            args.first_scenario_db.touch(exist_ok=False)
            create_database(args.first_scenario_db)
        except (OSError, sqlite3.Error) as error:
            parser.exit(1, f"Could not create {args.first_scenario_db}: {error}\n")
    try:
        run_stage1_agent(item_definition=item_definition, client=client, model=model,
                         first_scenario_db=args.first_scenario_db)
    except RuntimeError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
