"""Version 1 of the consolidated inventory exchanged between generation stages."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

NonblankText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class ArchitectureCitation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    element_id: str
    pointer: str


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
