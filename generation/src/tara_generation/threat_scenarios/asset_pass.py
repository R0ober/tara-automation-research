"""Identify threat scenarios for one consolidated asset (ISO/SAE 21434, clause 15.4).

One pass, step by step:

1. Load the asset, its claims (requirements) and the item's damage scenarios
   from the database.
2. If the previous attempt cited a field that does not exist, add a hint.
3. Ask the model. It may inspect the item and look up MITRE ATT&CK.
4. Check the answer: known requirements, valid citations, known damage scenarios.
5. Save the scenarios. Nothing is saved if any check fails.
"""

import json
from pathlib import Path

from langchain_core.language_models import BaseChatModel
from jsonpointer import resolve_pointer
from pydantic import BaseModel, Field

from tara_generation.contracts import ArchitectureCitation, NonblankText
from tara_generation.errors import InvalidCitationError, ModelAnswerError
from tara_generation.files import sha256_hex
from tara_generation.item.citations import CitationProblem, find_citation_problem
from tara_generation.item.lookup import JsonObject, matching_field_paths, parse_item_definition
from tara_generation.llm.agent_tools import build_item_tools, build_reference_tools
from tara_generation.llm.prompts import CITATION_CORRECTION_INSTRUCTION, THREAT_SCENARIOS_INSTRUCTIONS
from tara_generation.llm.structured import create_structured_agent, structured_answer
from tara_generation.threat_scenarios.store import AssetContext, NewScenario, ScenarioStore

# The most model steps (tool calls and answers) in one pass.
RECURSION_LIMIT = 30

# The start of the error message for a citation of a missing field. A later
# attempt finds the rejected pointer by looking for this text in the stored
# error, so keep the two in sync (see rejected_pointer_in).
MISSING_FIELD_ERROR = "Invalid evidence pointer: "


# The answer schema. The model sees these class and field names.
class DamageLink(BaseModel):
    pointer: str
    rationale: NonblankText


class ThreatScenario(BaseModel):
    description: NonblankText
    requirement_ids: list[NonblankText] = Field(min_length=1)
    evidence: list[ArchitectureCitation] = Field(min_length=1)
    damage_links: list[DamageLink]
    assumptions: list[NonblankText]


class AssetScenarios(BaseModel):
    scenarios: list[ThreatScenario]


def run_asset_pass(
    model: BaseChatModel,
    item_path: Path,
    store: ScenarioStore,
    asset_id: str,
    *,
    mitre_db: Path | None = None,
    iso_db: Path | None = None,
    previous_error: str | None = None,
) -> int:
    """Generates, checks and saves one asset's threat scenarios.

    Args:
        model: The chat model.
        item_path: The item definition the database was built from.
        store: The open run database.
        asset_id: The consolidated asset to analyse.
        mitre_db: Optional MITRE ATT&CK catalog for the lookup tool.
        iso_db: Optional ISO/SAE 21434 index for the lookup tool.
        previous_error: The error of this asset's last failed attempt, if any.

    Returns:
        The number of saved scenarios. Zero is a valid, completed answer.

    Raises:
        ValueError: If the inputs do not match, or the answer fails a check.
            Nothing is saved in that case.
    """
    item_bytes = item_path.read_bytes()
    item = parse_item_definition(item_bytes)
    store.check_item_hash(sha256_hex(item_bytes))
    context = store.load_asset_context(asset_id)

    # The model sees the requirements as "claims".
    prompt = {"asset": context.asset, "claims": context.requirements, "damage_scenarios": context.damage_scenarios}
    correction = citation_correction(item, previous_error)
    if correction is not None:
        prompt["citation_correction"] = correction

    agent = create_structured_agent(
        model,
        AssetScenarios,
        instructions=THREAT_SCENARIOS_INSTRUCTIONS,
        tools=build_item_tools(item) + build_reference_tools(mitre_db=mitre_db, iso_db=iso_db),
        trace=True,
    )
    result = agent.invoke(
        {"messages": [{"role": "user", "content": json.dumps(prompt)}]},
        config={"recursion_limit": RECURSION_LIMIT},
    )
    answer = structured_answer(result, AssetScenarios)

    scenarios = [check_scenario(scenario, item, context) for scenario in answer.scenarios]
    store.save_scenarios(asset_id, scenarios)
    return len(scenarios)


def check_scenario(scenario: ThreatScenario, item: JsonObject, context: AssetContext) -> NewScenario:
    """Checks one scenario from the model and converts it for saving.

    Raises:
        ModelAnswerError: It refers to a requirement of another asset, or to an
            unknown damage scenario.
        InvalidCitationError: A citation is outside its record or names a missing field.
    """
    if not set(scenario.requirement_ids).issubset(context.requirement_ids()):
        raise ModelAnswerError("Scenario references a requirement outside the assigned asset.")

    for citation in scenario.evidence:
        problem = find_citation_problem(item, citation)
        if problem is CitationProblem.OUTSIDE_RECORD:
            raise InvalidCitationError(f"Evidence outside {citation.element_id}: {citation.pointer}")
        if problem is CitationProblem.FIELD_NOT_FOUND:
            raise InvalidCitationError(f"{MISSING_FIELD_ERROR}{citation.pointer}")

    for link in scenario.damage_links:
        if link.pointer not in context.damage_pointers():
            raise ModelAnswerError(f"Unknown damage scenario: {link.pointer}")

    return NewScenario(
        description=scenario.description,
        requirement_ids=scenario.requirement_ids,
        evidence=[citation.model_dump() for citation in scenario.evidence],
        damage_links=[(link.pointer, link.rationale) for link in scenario.damage_links],
        assumptions=scenario.assumptions,
    )


def rejected_pointer_in(previous_error: str | None) -> str | None:
    """Returns the pointer rejected as a missing field, if that was the last error."""
    if previous_error and MISSING_FIELD_ERROR in previous_error:
        return previous_error.partition(MISSING_FIELD_ERROR)[2]
    return None


def citation_correction(item: JsonObject, previous_error: str | None) -> dict | None:
    """Builds a hint for the model after it cited a field that does not exist.

    The hint lists fields with the same name in the same architecture record,
    for example ``/components/3/hosted_software/1/x`` when the model cited
    ``/components/3/hosted_software/0/x``.

    Returns:
        ``None`` if the previous error was not a missing field, or the
        pointer is not inside a record of a top-level collection.
    """
    pointer = rejected_pointer_in(previous_error)
    if pointer is None:
        return None

    # A record pointer looks like /<collection>/<index>, e.g. /components/3.
    tokens = pointer.split("/")
    if len(tokens) < 4 or tokens[1] not in item or not tokens[2].isdecimal():
        return None
    record_pointer = "/".join(tokens[:3])
    record = resolve_pointer(item, record_pointer, default=None)
    if not isinstance(record, dict):
        return None

    return {
        "rejected": pointer,
        "matching_fields": matching_field_paths(record, record_pointer, tokens[-1]),
        "instruction": CITATION_CORRECTION_INSTRUCTION,
    }
