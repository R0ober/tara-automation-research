"""Generate and validate a tree for one saved threat scenario."""

import json
from pathlib import Path

from langchain_core.language_models import BaseChatModel

from tara_generation import files
from tara_generation.attack_path import tree
from tara_generation.item import lookup
from tara_generation.llm import agent_tools, prompts, structured
from tara_generation.threat_scenarios import scenario_store


def produce_tree(
    model: BaseChatModel, item_path: Path, store: scenario_store.ScenarioStore, threat_id: str
) -> tree.ReviewTree:
    """Returns a checked tree based on the saved scenario and its upstream evidence."""
    item_bytes = item_path.read_bytes()
    item = lookup.parse_item_definition(item_bytes)
    store.check_item_hash(files.sha256_hex(item_bytes))
    context = store.review_context(threat_id)
    agent = structured.create_structured_agent(
        model,
        tree.ReviewTree,
        instructions=prompts.ATTACK_TREE_INSTRUCTIONS,
        tools=agent_tools.build_item_tools(item),
        trace=True,
    )
    response = agent.invoke(
        {"messages": [{"role": "user", "content": json.dumps(context)}]},
        config={"recursion_limit": 40},
    )
    answer = structured.structured_answer(response, tree.ReviewTree)
    if answer.threat_id not in (None, threat_id):
        raise ValueError(f"Tree threat ID differs from {threat_id}.")
    problems = tree.check_references(item, answer)
    if problems:
        raise ValueError("\n".join(problems))
    return answer.model_copy(update={"threat_id": threat_id})
