"""The formats of the JSON files that one job writes and the next job reads.

    item-definition.json        (written by people, reviewed in TARAV)
      -> asset-candidates.json        CandidateInventory / CompletedCandidateInventory
      -> consolidated-inventory.json  ConsolidatedInventory
      -> scenarios.db + threat-scenarios.json  (see threat_scenarios/scenario_store.py)

Warning: ``ArchitectureCitation`` and ``AssetCandidate`` are also part of the
answer schema that the model fills in. Their class names, field names, field
order and docstrings are sent to the model. Renaming them or editing their
docstrings changes agent behaviour, and tests/test_model_surface.py will fail.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

NonblankText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


# --- Shared by all stages -------------------------------------------------------


# One piece of evidence: an element ID and a JSON Pointer to a field inside
# that element's record. (No docstring on purpose: it would be sent to the model.)
class ArchitectureCitation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    element_id: str
    pointer: str


# --- asset-candidates.json (written by asset_identification/candidates.py) -----


class AssetCandidate(BaseModel):
    """One proposed asset for human review."""

    model_config = ConfigDict(extra="forbid")
    name: NonblankText
    security_property: NonblankText
    justification: NonblankText
    evidence: list[ArchitectureCitation] = Field(min_length=1)


# An AssetCandidate as stored in the file, with its ID ("<function_id>:<n>").
class CandidateRecord(AssetCandidate):
    candidate_id: NonblankText


class CompletedFunction(BaseModel):
    function_id: NonblankText
    status: Literal["completed"]
    candidates: list[CandidateRecord]


# The candidate inventory after every function pass has completed.
# While a run is in progress, entries can also be "pending" or "failed";
# consolidation only accepts a fully completed file.
class CompletedCandidateInventory(BaseModel):
    schema_version: Literal[1]
    item_id: NonblankText
    input_sha256: Sha256
    functions: list[CompletedFunction] = Field(min_length=1)


# --- consolidated-inventory.json (written by asset_identification/consolidate.py)


# One security property claimed for an asset, copied from one candidate.
# Stage 2 calls these "requirements" in the database and "claims" in the prompt.
class AssetRequirement(BaseModel):
    function_id: NonblankText
    source_candidate_id: NonblankText
    security_property: NonblankText
    rationale: NonblankText
    evidence: list[ArchitectureCitation] = Field(min_length=1)


class ConsolidatedAsset(BaseModel):
    asset_id: NonblankText
    name: NonblankText
    requirements: list[AssetRequirement] = Field(min_length=1)


class ConsolidatedInventory(BaseModel):
    schema_version: Literal[1]
    review_status: Literal["unreviewed"]
    item_id: NonblankText
    input_sha256: Sha256
    candidate_inventory_sha256: Sha256
    assets: list[ConsolidatedAsset]
