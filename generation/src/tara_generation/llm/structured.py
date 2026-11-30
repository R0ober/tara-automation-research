"""Build agents that must finish with an answer in a fixed Pydantic schema.

Every agent in this package works the same way:

1. ``create_structured_agent(...)`` builds a LangChain agent. The answer
   schema becomes an extra "tool" that the model calls to submit its answer.
2. ``agent.invoke(...)`` runs the conversation: the model calls tools until it
   submits the answer.
3. ``structured_answer(result, Schema)`` takes the validated answer out of the
   result, or raises ``ModelAnswerError`` if the model never submitted one.
"""

from collections.abc import Sequence
from typing import Any, TypeVar

from langchain.agents import create_agent
from langchain.agents.structured_output import ToolStrategy
from langchain_core.language_models import BaseChatModel
from langchain_core.tools import BaseTool
from pydantic import BaseModel

from tara_generation.errors import ModelAnswerError
from tara_generation.llm.tracing import TRACING_MIDDLEWARE

Answer = TypeVar("Answer", bound=BaseModel)


def create_structured_agent(
    model: BaseChatModel,
    answer_schema: type[BaseModel],
    *,
    instructions: str | None = None,
    tools: Sequence[BaseTool] | None = None,
    trace: bool = False,
    checkpointer: Any = None,
):
    """Builds an agent whose final answer must match ``answer_schema``.

    Args:
        model: The chat model.
        answer_schema: The Pydantic model the answer must match. Its class
            name is the name of the tool the model calls to answer.
        instructions: Optional system prompt.
        tools: Tools the model may call before answering.
        trace: Log every model decision and tool call to stderr.
        checkpointer: Keeps the conversation between ``invoke`` calls, so a
            follow-up message continues the same thread.
    """
    return create_agent(
        model,
        tools=list(tools) if tools is not None else None,
        system_prompt=instructions,
        middleware=TRACING_MIDDLEWARE if trace else (),
        response_format=ToolStrategy(answer_schema),
        checkpointer=checkpointer,
    )


def structured_answer(result: dict, answer_schema: type[Answer]) -> Answer:
    """Returns the model's validated answer from an ``agent.invoke`` result.

    Raises:
        ModelAnswerError: If the model finished without submitting an answer.
    """
    answer = result.get("structured_response")
    if not isinstance(answer, answer_schema):
        raise ModelAnswerError(f"Expected a {answer_schema.__name__} response.")
    return answer
