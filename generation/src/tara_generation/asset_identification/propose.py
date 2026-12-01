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

from tara_generation import config, contracts, errors
from tara_generation.item import citations, lookup
from tara_generation.llm import agent_tools, prompts, structured

# The first answer plus one corrected answer.
MAX_ATTEMPTS = 2

# The most model steps (tool calls and answers) in one attempt.
RECURSION_LIMIT = 30


# The answer schema. The model sees this class name and docstring.
class FunctionCandidates(BaseModel):
    """The supported asset candidates for the assigned function."""

    model_config = ConfigDict(extra="forbid")
    candidates: list[contracts.AssetCandidate]


def architecture_view(item: lookup.JsonObject) -> lookup.JsonObject:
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
    architecture: lookup.JsonObject,
    function: lookup.JsonObject,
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
        if isinstance(message, ToolMessage) and message.name == "inspect_item_element" and message.status == "success"
    ]
    if function not in inspected:
        raise errors.InvalidCitationError(f"Inspect the assigned function at {function['pointer']} before answering.")

    for candidate in answer.candidates:
        for citation in candidate.evidence:
            source = lookup.inspect_item_element(architecture, citation.element_id)
            error = f"Unsupported citation: {citation.element_id} at {citation.pointer}."
            if source not in inspected:
                raise errors.InvalidCitationError(f"{error} Inspect the record before citing it.")
            if citations.find_citation_problem(architecture, citation) is not None:
                # Help the model by listing fields with the same name elsewhere in the record.
                field_name = citation.pointer.rsplit("/", 1)[-1]
                matches = lookup.matching_field_paths(source["record"], source["pointer"], field_name)
                if matches:
                    error += f" Matching fields in this record: {', '.join(matches)}."
                raise errors.InvalidCitationError(f"{error} Verify the evidence or drop the unsupported claim.")


def propose_assets(model: BaseChatModel, item: lookup.JsonObject, function_id: str) -> lookup.JsonObject:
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
    function = lookup.inspect_item_element(architecture, function_id)
    if function["kind"] != "functions":
        raise errors.ElementLookupError(f"Expected a function ID, got {function_id!r}.")

    agent = structured.create_structured_agent(
        model,
        FunctionCandidates,
        tools=agent_tools.build_item_tools(architecture),
        trace=True,
        # Keep the conversation between attempts, so a correction can reuse
        # earlier inspections. The serializer must be allowed to restore our
        # answer class from the saved conversation.
        checkpointer=InMemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=[FunctionCandidates])),
    )
    run_config = {"configurable": {"thread_id": function_id}, "recursion_limit": RECURSION_LIMIT}
    prompt = prompts.PROPOSE_ASSETS_TASK.format(function_id=function_id)

    for attempt in range(1, MAX_ATTEMPTS + 1):
        result = agent.invoke(
            {"messages": [{"role": "user", "content": prompt}], "structured_response": None},
            config=run_config,
        )
        try:
            answer = structured.structured_answer(result, FunctionCandidates)
            check_evidence(answer, result["messages"], architecture, function)
        except ValueError as error:
            if attempt == MAX_ATTEMPTS:
                raise
            prompt = f"{error} {prompts.PROPOSE_ASSETS_RETRY}"
        else:
            return {"function_id": function_id, **answer.model_dump()}
    raise AssertionError("unreachable: the loop always returns or raises")


def main() -> None:
    parser = argparse.ArgumentParser(description="Propose assets for one function in a reviewed item.")
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--function-id", help="Function to examine. Defaults to the first declared function.")
    args = parser.parse_args()
    try:
        item = lookup.load_item_definition(args.item)
        functions = item["item_definition"].get("functions", [])
        if not functions:
            raise ValueError("The item declares no functions.")
        function_id = args.function_id if args.function_id is not None else functions[0]["function_id"]
        result = propose_assets(config.create_chat_model(config.ASSET_IDENTIFICATION_CHAT), item, function_id)
    except (OSError, ValueError, APIError, GraphRecursionError) as error:
        parser.exit(1, f"Asset proposal failed: {error}\n")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
