"""Log what the model decides and what each tool returns, as JSON lines on stderr.

Both the asset and the threat scenario agents use these as LangChain middleware.
The Slurm log then shows every tool call, its result, and the final answer.
"""

import json
import sys
from collections.abc import Callable
from time import perf_counter

from langchain.agents.middleware import AgentState, ToolCallRequest, after_model, wrap_tool_call
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.runtime import Runtime


def _emit(event: str, **fields: object) -> None:
    line = json.dumps({"event": event, **fields}, ensure_ascii=False)
    sys.stderr.write(line + "\n")
    sys.stderr.flush()


@after_model
def log_model_decision(state: AgentState, runtime: Runtime) -> None:
    """Logs the text, reasoning blocks, and tool requests in one model reply."""
    # LangChain can append a tool acknowledgement after a structured answer.
    message = next(msg for msg in reversed(state["messages"]) if isinstance(msg, AIMessage))
    answer = state.get("structured_response")

    if isinstance(message.content, list):
        for block in message.content:
            if isinstance(block, dict) and block.get("type") in {"reasoning", "thinking"}:
                text = block.get("reasoning") or block.get("thinking") or block.get("text")
                if isinstance(text, str) and text:
                    _emit("model_reasoning", text=text)

    if message.text:
        _emit("model_text", text=message.text)
    for call in message.tool_calls:
        if answer is not None and call["name"] == type(answer).__name__:
            _emit("model_answer", call_id=call["id"], answer=call["args"])
            continue
        _emit("tool_request", call_id=call["id"], name=call["name"], args=call["args"])
    for call in message.invalid_tool_calls:
        _emit("invalid_tool_request", call_id=call["id"], name=call["name"], args=call["args"])


@wrap_tool_call
def log_tool_result(
    request: ToolCallRequest,
    handler: Callable[[ToolCallRequest], ToolMessage],
) -> ToolMessage:
    """Times an item tool call and logs its result or the error it raised."""
    call = request.tool_call
    identity = {"call_id": call["id"], "name": call["name"]}
    start = perf_counter()
    try:
        result = handler(request)
    except Exception as error:
        elapsed_ms = round((perf_counter() - start) * 1000, 2)
        _emit("tool_error", **identity, elapsed_ms=elapsed_ms, error=str(error))
        raise

    elapsed_ms = round((perf_counter() - start) * 1000, 2)
    output = result.content
    if isinstance(output, str):
        try:
            output = json.loads(output)
        except json.JSONDecodeError:
            pass  # Some tools return plain text, including error messages.
    _emit("tool_result", **identity, elapsed_ms=elapsed_ms, status=result.status, output=output)
    return result


# Pass this list as ``middleware=`` to create_agent to trace an agent.
TRACING_MIDDLEWARE = [log_model_decision, log_tool_result]
