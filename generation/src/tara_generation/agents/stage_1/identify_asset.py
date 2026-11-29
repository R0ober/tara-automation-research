import argparse
import json
import os
from pathlib import Path

from langchain.agents import create_agent
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import BaseMessage, ToolMessage
from langchain_openai import ChatOpenAI
from langgraph.errors import GraphRecursionError
from openai import APIError

from tara_generation.agents.stage_1.middleware import log_model_decision, log_tool_result
from tara_generation.agents.stage_1.tools import build_stage1_tools
from tara_generation.model_client import read_model_settings
from tara_generation.tools.item_definition import JsonObject, get_item_definition, list_item_elements


TASK = (
    "Identify one asset declared in the item. Use the item tools to find evidence. "
    "Return one JSON object with the exact id, name, and pointer of that asset. "
    "Copy all three values from the item. Return only the JSON object."
)


def identify_asset(model: BaseChatModel, item: JsonObject) -> JsonObject:
    """Identifies one declared asset and checks its citation against the item.

    Args:
      model: A chat model that supports tool calls.
      item: The complete item definition for this run.

    Returns:
      The verified asset ID, name, and JSON Pointer.

    Raises:
      ValueError: If the answer is invalid or lacks supporting tool evidence.
    """
    agent = create_agent(
        model,
        tools=build_stage1_tools(item),
        middleware=[log_model_decision, log_tool_result],
    )
    result = agent.invoke(
        {"messages": [{"role": "user", "content": TASK}]},
        config={"recursion_limit": 18},
    )
    return verify_citation(result["messages"], item)


def verify_citation(messages: list[BaseMessage], item: JsonObject) -> JsonObject:
    """Checks that the answer cites an asset the model saw in a tool result.

    Args:
      messages: The message history returned by the agent.
      item: The item definition used by the tools.

    Returns:
      The matching asset summary from the item definition.

    Raises:
      ValueError: If the answer or its source citation is invalid.
    """
    try:
        citation = json.loads(messages[-1].text)
    except ValueError as error:
        raise ValueError("Expected a JSON object with id, name, and pointer.") from error

    seen_pointers = set()
    for message in messages:
        if not isinstance(message, ToolMessage) or message.status != "success":
            continue
        if message.name == "list_item_elements":
            seen_pointers.update(row["pointer"] for row in json.loads(message.text))
        elif message.name == "inspect_item_element":
            seen_pointers.add(json.loads(message.text)["pointer"])

    for asset in list_item_elements(item, "assets"):
        if citation == asset and asset["pointer"] in seen_pointers:
            return asset
    raise ValueError("The citation must match an asset returned by an item tool.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Identify and cite one asset in an item definition.")
    parser.add_argument("--item", type=Path, required=True)
    args = parser.parse_args()
    try:
        item = get_item_definition(args.item)
        base_url, model_name = read_model_settings()
        model = ChatOpenAI(
            model=model_name,
            base_url=base_url,
            api_key=os.environ.get("OPENAI_API_KEY") or "unused",
            temperature=0,
            timeout=120,
            max_retries=0,
            max_tokens=2048,
        )
        asset = identify_asset(model, item)
    except (OSError, ValueError, APIError, GraphRecursionError) as error:
        parser.exit(1, f"Asset identification failed: {error}\n")
    print(json.dumps(asset, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
