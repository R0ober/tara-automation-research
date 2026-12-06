"""The Stage 3 attack tree format, and the checks a tree must pass before it is saved."""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tara_generation import contracts, errors
from tara_generation.item import citations, lookup


class Feasibility(BaseModel):
    model_config = ConfigDict(extra="forbid")
    feasibility_rating: Literal["High", "Medium", "Low", "Very low"]
    rationale: contracts.NonblankText


class TreeNode(BaseModel):
    # Every field is required, nullable where it can be empty. The model server's
    # grammar writes required fields first and optional ones only in schema order,
    # so an optional field (a rating, a parent ID) was often skipped and could not
    # be added afterwards. Required fields are written in the order declared here.
    model_config = ConfigDict(extra="forbid")
    node_id: contracts.NonblankText
    parent_node_id: contracts.NonblankText | None = Field(description="The parent node ID. null only for ROOT.")
    node_type: Literal["ROOT", "OR_GATE", "AND_GATE", "LEAF_EXPLOIT"]
    sequence_order: int = Field(description="Order among siblings, starting at 0.")
    description: contracts.NonblankText
    component_id: contracts.NonblankText | None = Field(description="The component or instance ID, or null.")
    entry_point: contracts.NonblankText | None = Field(
        description="An interface_id that the component declares, or null."
    )
    evidence: contracts.ArchitectureCitation | None = Field(description="An item citation, or null.")
    feasibility: Feasibility | None = Field(description="The rating for a LEAF_EXPLOIT. null for ROOT and gates.")
    assumptions: list[contracts.NonblankText] = Field(description="Conditions the item does not confirm, or [].")


class ReviewTree(BaseModel):
    model_config = ConfigDict(extra="forbid")
    threat_id: contracts.NonblankText | None = None
    nodes: list[TreeNode] = Field(min_length=1)

    @model_validator(mode="after")
    def check_structure(self) -> Self:
        """Checks that each parent chain ends at the single root."""
        parents = {}
        roots = []
        unrated = [node.node_id for node in self.nodes if node.node_type == "LEAF_EXPLOIT" and node.feasibility is None]
        if unrated:
            raise ValueError(
                f"Every LEAF_EXPLOIT needs feasibility, including leaves with assumptions. Missing on: {unrated}."
            )
        for node in self.nodes:
            if node.node_id in parents:
                raise ValueError(f"Duplicate node ID {node.node_id!r}.")
            parents[node.node_id] = node.parent_node_id
            if node.node_type == "ROOT":
                if node.parent_node_id is not None:
                    raise ValueError(f"ROOT {node.node_id!r} has a parent.")
                roots.append(node.node_id)
            elif node.parent_node_id is None:
                raise ValueError(f"Node {node.node_id!r} needs a parent.")

        if len(roots) != 1:
            raise ValueError(f"Expected one ROOT, found {len(roots)}.")
        connected = set(roots)
        for node_id in parents:
            chain = set()
            current = node_id
            while current not in connected:
                if current in chain:
                    raise ValueError(f"Cycle at node {current!r}.")
                chain.add(current)
                parent = parents[current]
                if parent not in parents:
                    raise ValueError(f"Node {current!r} references unknown parent {parent!r}.")
                current = parent
            connected.update(chain)

        # One gate under ROOT says whether its branches are alternatives or all
        # required, so the tree's overall feasibility is defined.
        root_children = [node for node in self.nodes if node.parent_node_id == roots[0]]
        if len(root_children) != 1 or root_children[0].node_type not in ("AND_GATE", "OR_GATE"):
            raise ValueError(
                f"ROOT {roots[0]!r} needs exactly one child, an AND_GATE or OR_GATE. "
                f"Found: {[node.node_id for node in root_children]}."
            )
        return self


def _component_interfaces(item: lookup.JsonObject) -> dict[str, set[str]]:
    """Maps each component ID and instance ID to the interface IDs its component declares."""
    interfaces = {}
    for component in item.get("components", []):
        declared = set(component.get("interfaces", []))
        interfaces[component["component_id"]] = declared
        for instance in component.get("instances", []):
            interfaces[instance["instance_id"]] = declared
    return interfaces


def check_references(item: lookup.JsonObject, tree: ReviewTree) -> list[str]:
    """Returns node-specific errors for component IDs, entry points, and citations in the tree."""
    interfaces = _component_interfaces(item)
    problems = []
    for node in tree.nodes:
        if node.component_id is not None and node.component_id not in interfaces:
            problems.append(f"{node.node_id}: unknown component or instance {node.component_id!r}")
        elif node.entry_point is not None:
            if node.component_id is None:
                problems.append(f"{node.node_id}: entry point {node.entry_point!r} needs a component_id")
            elif node.entry_point not in interfaces[node.component_id]:
                declared = sorted(interfaces[node.component_id])
                problems.append(
                    f"{node.node_id}: {node.component_id!r} does not declare interface {node.entry_point!r}. "
                    f"Declared: {declared}"
                )
        if node.evidence is None:
            continue
        try:
            problem = citations.find_citation_problem(item, node.evidence)
        except errors.ElementLookupError as error:
            problems.append(f"{node.node_id}: {error}")
        else:
            if problem is not None:
                problems.append(f"{node.node_id}: {node.evidence.pointer!r}: {problem.value}")
    return problems
