"""Merge the per-function candidates into one list of assets.

Different functions often propose the same asset (for example, two functions
both need the brake request to be authentic). The model groups candidates that
describe the same asset. Our code then checks the grouping and builds the
consolidated inventory, copying every candidate in as one "requirement".

Input:  asset-candidates.json (every function must be completed)
Output: consolidated-inventory.json

Minerva runs this as the "consolidate" job (see experiments/demo/pipeline/job.sh).
"""

import argparse
import json
from collections import Counter
from pathlib import Path

from langchain_core.language_models import BaseChatModel
from langgraph.errors import GraphRecursionError
from openai import APIError
from pydantic import BaseModel, Field

from tara_generation.config import ASSET_IDENTIFICATION_CHAT, create_chat_model
from tara_generation.contracts import (
    CandidateRecord,
    CompletedCandidateInventory,
    ConsolidatedInventory,
    NonblankText,
)
from tara_generation.errors import InvalidInputError, ModelAnswerError
from tara_generation.files import sha256_hex, write_json_atomically
from tara_generation.llm.prompts import GROUP_CANDIDATES_INSTRUCTIONS
from tara_generation.llm.structured import create_structured_agent, structured_answer

# Grouping needs no tools, so the model should answer straight away.
RECURSION_LIMIT = 6


# The answer schema. The model sees these class and field names.
class AssetGroup(BaseModel):
    name: NonblankText
    candidate_ids: list[NonblankText] = Field(min_length=1)


class Grouping(BaseModel):
    groups: list[AssetGroup]


# candidate_id -> (function_id, candidate)
CandidateIndex = dict[str, tuple[str, CandidateRecord]]


def index_candidates(inventory: CompletedCandidateInventory) -> CandidateIndex:
    """Maps every candidate ID to its function and candidate.

    Raises:
        InvalidInputError: If a function ID or candidate ID appears twice.
    """
    index: CandidateIndex = {}
    seen_functions = set()
    for entry in inventory.functions:
        if entry.function_id in seen_functions:
            raise InvalidInputError(f"Duplicate function ID: {entry.function_id}")
        seen_functions.add(entry.function_id)
        for candidate in entry.candidates:
            if candidate.candidate_id in index:
                raise InvalidInputError(f"Duplicate candidate ID: {candidate.candidate_id}")
            index[candidate.candidate_id] = (entry.function_id, candidate)
    return index


def ask_model_to_group(model: BaseChatModel, candidates: CandidateIndex) -> list[AssetGroup]:
    """Asks the model which candidates describe the same asset."""
    records = [{"function_id": function_id, **candidate.model_dump()} for function_id, candidate in candidates.values()]
    agent = create_structured_agent(model, Grouping, instructions=GROUP_CANDIDATES_INSTRUCTIONS)
    result = agent.invoke(
        {"messages": [{"role": "user", "content": json.dumps(records)}]},
        config={"recursion_limit": RECURSION_LIMIT},
    )
    return structured_answer(result, Grouping).groups


def check_every_candidate_used_once(groups: list[AssetGroup], candidates: CandidateIndex) -> None:
    """Raises ModelAnswerError unless the groups use each candidate ID exactly once."""
    counts = Counter(candidate_id for group in groups for candidate_id in group.candidate_ids)
    if counts != Counter(candidates.keys()):
        missing = sorted(candidates.keys() - counts.keys())
        unknown = sorted(counts.keys() - candidates.keys())
        repeated = sorted(candidate_id for candidate_id, count in counts.items() if count > 1)
        raise ModelAnswerError(f"Invalid grouping. Missing: {missing}. Unknown: {unknown}. Repeated: {repeated}.")


def build_assets(item_id: str, groups: list[AssetGroup], candidates: CandidateIndex) -> list[dict]:
    """Turns each group into an asset with one requirement per candidate.

    The asset ID uses the group's smallest candidate ID, so it does not depend
    on the order in which the model listed the groups.
    """
    assets = []
    for group in sorted(groups, key=lambda group: min(group.candidate_ids)):
        requirements = []
        for candidate_id in sorted(group.candidate_ids):
            function_id, candidate = candidates[candidate_id]
            requirements.append(
                {
                    "function_id": function_id,
                    "source_candidate_id": candidate_id,
                    "security_property": candidate.security_property.lower(),
                    "rationale": candidate.justification,
                    "evidence": [citation.model_dump() for citation in candidate.evidence],
                }
            )
        assets.append(
            {
                "asset_id": f"{item_id}:asset:{min(group.candidate_ids)}",
                "name": group.name,
                "requirements": requirements,
            }
        )
    return assets


def consolidate(model: BaseChatModel, candidate_inventory_bytes: bytes) -> dict:
    """Groups the candidates into assets.

    Args:
        model: Chat model with structured tool-call support.
        candidate_inventory_bytes: The exact bytes of a completed asset-candidates.json.

    Returns:
        The consolidated inventory, linked to its input by SHA-256.

    Raises:
        ValueError: If the input is invalid or the model's grouping is not a
            partition of the candidates.
    """
    inventory = CompletedCandidateInventory.model_validate_json(candidate_inventory_bytes)
    candidates = index_candidates(inventory)
    groups = ask_model_to_group(model, candidates) if candidates else []
    check_every_candidate_used_once(groups, candidates)

    return ConsolidatedInventory(
        schema_version=1,
        review_status="unreviewed",
        item_id=inventory.item_id,
        input_sha256=inventory.input_sha256,
        candidate_inventory_sha256=sha256_hex(candidate_inventory_bytes),
        assets=build_assets(inventory.item_id, groups, candidates),
    ).model_dump()


def main() -> None:
    parser = argparse.ArgumentParser(description="Group asset candidates into a consolidated inventory.")
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = consolidate(create_chat_model(ASSET_IDENTIFICATION_CHAT), args.inventory.read_bytes())
        write_json_atomically(args.output, result, must_not_exist=True)
    except (ValueError, OSError, APIError, GraphRecursionError) as error:
        parser.exit(1, f"Asset consolidation failed: {error}\n")


if __name__ == "__main__":
    main()
