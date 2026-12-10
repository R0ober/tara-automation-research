"""Generate and validate mitigations and treatment for threat scenarios."""
import json
from pathlib import Path
from langchain_core.language_models import BaseChatModel

from tara_generation.impact_determination.schema import MitigationAnswer
from tara_generation.item import lookup
from tara_generation.llm import agent_tools, prompts, structured

def produce_mitigations(model: BaseChatModel, item: lookup.JsonObject, threat_scenario: dict) -> MitigationAnswer:
    """Returns structured ISO 21434 risk treatment and requirements based on the threat scenario."""
    agent = structured.create_structured_agent(
        model,
        MitigationAnswer,
        instructions=prompts.STAGE_4_MITIGATION_INSTRUCTIONS,
        tools=agent_tools.build_item_tools(item),
        trace=True,
    )
    response = agent.invoke(
        {"messages": [{"role": "user", "content": json.dumps(threat_scenario)}]},
        config={"recursion_limit": 30},
    )
    return structured.structured_answer(response, MitigationAnswer)