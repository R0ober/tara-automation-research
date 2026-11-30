import argparse
import json
import os
from pathlib import Path
from typing import Annotated

from jsonpointer import EndOfList, JsonPointerException, escape, resolve_pointer
from langchain.agents import create_agent
from langchain.agents.structured_output import ToolStrategy
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import BaseMessage, ToolMessage
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.errors import GraphRecursionError
from openai import APIError
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from tara_generation.agents.stage_1.middleware import log_model_decision, log_tool_result
from tara_generation.agents.stage_1.tools import build_stage1_tools
from tara_generation.model_client import read_model_settings
from tara_generation.tools.item_definition import JsonObject, get_item_definition, inspect_item_element


TASK = (
    "Inspect function {function_id} and the architecture records relevant to it. "
    "Identify the distinct assets that this function uses or produces and that need protection. "
    "Once you have enough evidence, submit FunctionCandidates immediately. "
    "Include every supported candidate, or an empty list if you find none. "
    "For each candidate, name one cybersecurity property, explain in one sentence "
    "how its loss would affect the function, and cite inspected records by exact ID and JSON Pointer."
)

NonblankText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class ArchitectureCitation(BaseModel):
    """An inspected architecture record or a field within it."""

    model_config = ConfigDict(extra="forbid")
    element_id: str
    pointer: str


class AssetCandidate(BaseModel):
    """One proposed asset for human review."""

    model_config = ConfigDict(extra="forbid")
    name: NonblankText
    security_property: NonblankText
    justification: NonblankText
    evidence: list[ArchitectureCitation] = Field(min_length=1)


class FunctionCandidates(BaseModel):
    """The supported asset candidates for the assigned function."""

    model_config = ConfigDict(extra="forbid")
    candidates: list[AssetCandidate]


def architecture_view(item: JsonObject) -> JsonObject:
    """Selects the four architecture collections and preserves their source paths.

    Args:
      item: The reviewed item definition.

    Returns:
      A view for the read-only tools. Asset and damage records stay in the original item.
    """
    return {
        "item_definition": {"functions": item["item_definition"].get("functions", [])},
        "components": item.get("components", []),
        "connections": item.get("connections", []),
        "interfaces": item.get("interfaces", []),
    }


def _points_into_record(pointer: str, source: JsonObject) -> bool:
    """Returns whether a JSON Pointer identifies the record or an existing descendant."""
    root = source["pointer"]
    if pointer == root:
        return True
    if not pointer.startswith(root + "/"):
        return False
    try:
        value = resolve_pointer(source["record"], pointer[len(root):])
    except JsonPointerException:
        return False
    # An array's '-' token denotes the insertion point after the last element.
    return not isinstance(value, EndOfList)


def _matching_field_paths(value: object, path: str, field_token: str) -> list[str]:
    """Finds object fields with the same escaped JSON Pointer token."""
    matches = []
    if isinstance(value, dict):
        for key, child in value.items():
            token = escape(key)
            child_path = f"{path}/{token}"
            if token == field_token:
                matches.append(child_path)
            matches.extend(_matching_field_paths(child, child_path, field_token))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            matches.extend(_matching_field_paths(child, f"{path}/{index}", field_token))
    return matches


def check_evidence(
    answer: FunctionCandidates,
    messages: list[BaseMessage],
    architecture: JsonObject,
    function: JsonObject,
) -> None:
    """Checks the assigned function and every cited record against successful inspections."""
    inspected = [
        json.loads(message.text)
        for message in messages
        if isinstance(message, ToolMessage)
        and message.name == "inspect_item_element"
        and message.status == "success"
    ]
    if function not in inspected:
        raise ValueError(f"Inspect the assigned function at {function['pointer']} before answering.")
    for candidate in answer.candidates:
        for citation in candidate.evidence:
            source = inspect_item_element(architecture, citation.element_id)
            error = f"Unsupported citation: {citation.element_id} at {citation.pointer}."
            if source not in inspected:
                raise ValueError(f"{error} Inspect the record before citing it.")
            if not _points_into_record(citation.pointer, source):
                token = citation.pointer.rsplit("/", 1)[-1]
                matches = _matching_field_paths(source["record"], source["pointer"], token)
                if matches:
                    error += f" Matching fields in this record: {', '.join(matches)}."
                raise ValueError(f"{error} Verify the evidence or drop the unsupported claim.")


def propose_assets(model: BaseChatModel, item: JsonObject, function_id: str) -> JsonObject:
    """Proposes zero or more assets for one declared function.

    Args:
      model: A chat model that supports tool calls.
      item: The reviewed item definition.
      function_id: The exact ID of the function to examine.

    Returns:
      The assigned function ID and its candidates with verified citations.

    Raises:
      ValueError: If the function is invalid or the answer fails verification twice.
    """
    architecture = architecture_view(item)
    function = inspect_item_element(architecture, function_id)
    if function["kind"] != "functions":
        raise ValueError(f"Expected a function ID, got {function_id!r}.")

    serde = JsonPlusSerializer(allowed_msgpack_modules=[FunctionCandidates])
    agent = create_agent(
        model,
        tools=build_stage1_tools(architecture),
        middleware=[log_model_decision, log_tool_result],
        response_format=ToolStrategy(FunctionCandidates),
        checkpointer=InMemorySaver(serde=serde),
    )
    config = {"configurable": {"thread_id": function_id}, "recursion_limit": 30}
    prompt = TASK.format(function_id=function_id)
    for attempt in range(2):
        result = agent.invoke(
            {"messages": [{"role": "user", "content": prompt}], "structured_response": None},
            config=config,
        )
        answer = result.get("structured_response")
        try:
            if answer is None:
                raise ValueError("Expected a FunctionCandidates response.")
            check_evidence(answer, result["messages"], architecture, function)
        except ValueError as error:
            if attempt == 1:
                raise
            prompt = f"{error} Correct the response using this thread's inspections."
        else:
            return {"function_id": function_id, **answer.model_dump()}


def create_proposal_model() -> ChatOpenAI:
    """Builds the configured chat client for architecture inspections."""
    base_url, model_name = read_model_settings()
    return ChatOpenAI(
        model=model_name,
        base_url=base_url,
        api_key=os.environ.get("OPENAI_API_KEY") or "unused",
        temperature=0,
        timeout=720,
        max_retries=0,
        max_tokens=16384,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Propose assets for one function in a reviewed item.")
    parser.add_argument("--item", type=Path, required=True)
    parser.add_argument("--function-id", help="Function to examine. Defaults to the first declared function.")
    args = parser.parse_args()
    try:
        item = get_item_definition(args.item)
        functions = item["item_definition"].get("functions", [])
        if not functions:
            raise ValueError("The item declares no functions.")
        function_id = args.function_id if args.function_id is not None else functions[0]["function_id"]
        model = create_proposal_model()
        result = propose_assets(model, item, function_id)
    except (OSError, ValueError, APIError, GraphRecursionError) as error:
        parser.exit(1, f"Asset proposal failed: {error}\n")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
