"""Propose assets for one function of the item (ISO/SAE 21434, clause 15.3).

How one pass works:

1. The model gets read-only tools over the item's *architecture* (functions,
   components, connections, interfaces). It cannot see the assets and damage
   scenarios already written in the item, so it cannot copy them.
2. It inspects records and submits ``FunctionCandidates``.
3. ``check_evidence`` verifies that the model inspected the assigned function
   and every record it cites, and that each cited field exists.
4. If the check fails, the error text is sent back in the same conversation
   and the model gets one more try.

Run one pass by hand:
    python -m tara_generation.asset_identification.propose --item item.json --function-id FUNC-01
"""

import argparse
import json
from pathlib import Path

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import BaseMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.errors import GraphRecursionError
from openai import APIError
from pydantic import BaseModel, ConfigDict

from tara_generation.config import ASSET_IDENTIFICATION_CHAT, create_chat_model
from tara_generation.contracts import AssetCandidate
from tara_generation.errors import ElementLookupError, InvalidCitationError
from tara_generation.item.citations import find_citation_problem
from tara_generation.item.lookup import (
    JsonObject,
    inspect_item_element,
    load_item_definition,
    matching_field_paths,
)
from tara_generation.llm.agent_tools import build_item_tools
from tara_generation.llm.prompts import PROPOSE_ASSETS_RETRY, PROPOSE_ASSETS_TASK
from tara_generation.llm.structured import create_structured_agent, structured_answer

# The first answer plus one corrected answer.
MAX_ATTEMPTS = 2

# The most model steps (tool calls and answers) in one attempt.
RECURSION_LIMIT = 30


# The answer schema. The model sees this class name and docstring.
class FunctionCandidates(BaseModel):
    """The supported asset candidates for the assigned function."""

    model_config = ConfigDict(extra="forbid")
    candidates: list[AssetCandidate]


def architecture_view(item: JsonObject) -> JsonObject:
    """Returns only the architecture parts of the item, at their original JSON Pointers.

    Assets and damage scenarios are left out on purpose: the model should find
    assets from the architecture, not copy the ones a person already wrote.
    """
    return {
        "item_definition": {"functions": item["item_definition"].get("functions", [])},
        "components": item.get("components", []),
        "connections": item.get("connections", []),
        "interfaces": item.get("interfaces", []),
    }


def check_evidence(
    answer: FunctionCandidates,
    messages: list[BaseMessage],
    architecture: JsonObject,
    function: JsonObject,
) -> None:
    """Checks that the answer is backed by records the model actually inspected.

    The error messages are sent back to the model, so they say how to fix the answer.

    Raises:
        InvalidCitationError: The function or a cited record was not inspected,
            or a cited field does not exist.
        ElementLookupError: A citation names an unknown element.
    """
    inspected = [
        json.loads(message.text)
        for message in messages
        if isinstance(message, ToolMessage)
        and message.name == "inspect_item_element"
        and message.status == "success"
    ]
    if function not in inspected:
        raise InvalidCitationError(f"Inspect the assigned function at {function['pointer']} before answering.")

    for candidate in answer.candidates:
        for citation in candidate.evidence:
            source = inspect_item_element(architecture, citation.element_id)
            error = f"Unsupported citation: {citation.element_id} at {citation.pointer}."
            if source not in inspected:
                raise InvalidCitationError(f"{error} Inspect the record before citing it.")
            if find_citation_problem(architecture, citation) is not None:
                # Help the model by listing fields with the same name elsewhere in the record.
                field_name = citation.pointer.rsplit("/", 1)[-1]
                matches = matching_field_paths(source["record"], source["pointer"], field_name)
                if matches:
                    error += f" Matching fields in this record: {', '.join(matches)}."
                raise InvalidCitationError(f"{error} Verify the evidence or drop the unsupported claim.")


def propose_assets(model: BaseChatModel, item: JsonObject, function_id: str) -> JsonObject:
    """Proposes zero or more assets for one declared function.

    Args:
        model: A chat model that supports tool calls.
        item: The reviewed item definition.
        function_id: The exact ID of the function to examine.

    Returns:
        ``{"function_id": ..., "candidates": [...]}`` with verified citations.

    Raises:
        ElementLookupError: If ``function_id`` is not a function in the item.
        ValueError: If the answer still fails the checks after the last attempt.
    """
    architecture = architecture_view(item)
    function = inspect_item_element(architecture, function_id)
    if function["kind"] != "functions":
        raise ElementLookupError(f"Expected a function ID, got {function_id!r}.")

    agent = create_structured_agent(
        model,
        FunctionCandidates,
        tools=build_item_tools(architecture),
        trace=True,
        # Keep the conversation between attempts, so a correction can reuse
        # earlier inspections. The serializer must be allowed to restore our
        # answer class from the saved conversation.
        checkpointer=InMemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=[FunctionCandidates])),
    )
    config = {"configurable": {"thread_id": function_id}, "recursion_limit": RECURSION_LIMIT}
    prompt = PROPOSE_ASSETS_TASK.format(function_id=function_id)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        result = agent.invoke(
            {"messages": [{"role": "user", "content": prompt}], "structured_response": None},
            config=config,
        )
        try:
            answer = structured_answer(result, FunctionCandidates)
            check_evidence(answer, result["messages"], architecture, function)
        except ValueError as error:
            if attempt == MAX_ATTEMPTS:
                raise
            prompt = f"{error} {PROPOSE_ASSETS_RETRY}"
        else:
            return {"function_id": function_id, **answer.model_dump()}
    raise AssertionError("unreachable: the loop always returns or raises")


def main() -> None:
    parser = argparse.ArgumentParser(description="Propose assets for one function in a reviewed item.")
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--function-id", help="Function to examine. Defaults to the first declared function.")
    args = parser.parse_args()
    try:
        item = load_item_definition(args.item)
        functions = item["item_definition"].get("functions", [])
        if not functions:
            raise ValueError("The item declares no functions.")
        function_id = args.function_id if args.function_id is not None else functions[0]["function_id"]
        result = propose_assets(create_chat_model(ASSET_IDENTIFICATION_CHAT), item, function_id)
    except (OSError, ValueError, APIError, GraphRecursionError) as error:
        parser.exit(1, f"Asset proposal failed: {error}\n")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
