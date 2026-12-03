"""Check the component IDs and evidence citations in a supplied tree document."""

import argparse
import sqlite3
from pathlib import Path

from pydantic import BaseModel, Field

from tara_generation import contracts, errors, files
from tara_generation.item import citations, lookup
from tara_generation.threat_scenarios import scenario_store


class NodeReferences(BaseModel):
    """The subset of a tree node needed for a reference check."""

    node_id: str = Field(min_length=1)
    component_id: str | None = None
    evidence: contracts.ArchitectureCitation | None = None


class TreeReferences(BaseModel):
    threat_id: str | None = Field(default=None, min_length=1)
    nodes: list[NodeReferences] = Field(min_length=1)


def check_references(item: lookup.JsonObject, tree: TreeReferences) -> list[str]:
    """Returns node-specific errors for component IDs and citations in the document."""
    component_ids = set()
    for component in item.get("components", []):
        component_ids.add(component["component_id"])
        component_ids.update(instance["instance_id"] for instance in component.get("instances", []))

    problems = []
    for node in tree.nodes:
        if node.component_id is not None and node.component_id not in component_ids:
            problems.append(f"{node.node_id}: unknown component or instance {node.component_id!r}")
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--tree", required=True, type=Path)
    parser.add_argument("--database", type=Path, help="Look up the reviewed scenario in this run database.")
    parser.add_argument("--threat-id", help="Select the scenario when the tree has no threat_id.")
    args = parser.parse_args()
    if args.threat_id and not args.database:
        parser.error("--threat-id requires --database")
    try:
        item_bytes = args.item.read_bytes()
        item = lookup.parse_item_definition(item_bytes)
        tree = TreeReferences.model_validate_json(args.tree.read_bytes())
        if args.database:
            threat_id = tree.threat_id or args.threat_id
            if not threat_id:
                parser.error("Supply a threat_id in the tree or pass --threat-id.")
            if args.threat_id and args.threat_id != threat_id:
                parser.error("--threat-id differs from the threat_id in the tree.")
            with scenario_store.ScenarioStore.open(args.database, read_only=True) as store:
                store.check_item_hash(files.sha256_hex(item_bytes))
                asset_id, asset_name, description = store.describe_threat(threat_id)
            print(f"Threat  {threat_id}\nAsset   {asset_id} ({asset_name})\n{description}")
        problems = check_references(item, tree)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"{error}\n")
    if problems:
        parser.exit(1, "\n".join(problems) + "\n")
    components = sum(node.component_id is not None for node in tree.nodes)
    evidence = sum(node.evidence is not None for node in tree.nodes)
    print(f"Checked {components} component references and {evidence} citations across {len(tree.nodes)} nodes.")


if __name__ == "__main__":
    main()
