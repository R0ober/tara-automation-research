import json

import pytest

from tara_generation.attack_path import tree

import helpers

node = helpers.tree_node
RATED = {"feasibility_rating": "Low", "rationale": "Example"}


def test_reads_and_preserves_a_complete_tree():
    leaf = node("L", "LEAF_EXPLOIT", "G")
    leaf.update(
        sequence_order=2,
        component_id="C1",
        entry_point="Example interface",
        evidence={"element_id": "C1", "pointer": "/components/0"},
        feasibility={"feasibility_rating": "Low", "rationale": "Reviewer assessment"},
    )
    document = {"threat_id": "T1", "nodes": [leaf, node("R", "ROOT"), node("G", "OR_GATE", "R")]}
    parsed = tree.ReviewTree.model_validate_json(json.dumps(document))
    assert json.loads(parsed.model_dump_json()) == document


@pytest.mark.parametrize(
    ("nodes", "error"),
    [
        ([node("R", "ROOT"), node("R", "OR_GATE", "R")], "Duplicate node ID"),
        ([node("R", "ROOT"), node("G", "AND_GATE", "missing")], "unknown parent"),
        ([node("R", "ROOT"), node("A", "AND_GATE", "B"), node("B", "OR_GATE", "A")], "Cycle"),
        ([node("R", "ROOT"), node("S", "ROOT")], "Expected one ROOT"),
        ([node("R", "ROOT", "R")], "has a parent"),
        ([node("G", "AND_GATE")], "needs a parent"),
        ([node("R", "ROOT"), node("L", "LEAF_EXPLOIT", "R")], "Missing on: \\['L'\\]"),
        ([node("R", "ROOT"), node("G", "OR_GATE", "R"), node("H", "AND_GATE", "R")], "exactly one child"),
        ([node("R", "ROOT"), node("L", "LEAF_EXPLOIT", "R", feasibility=RATED)], "exactly one child"),
        ([node("R", "ROOT")], "exactly one child"),
    ],
)
def test_rejects_malformed_trees(nodes, error):
    with pytest.raises(ValueError, match=error):
        tree.ReviewTree.model_validate({"nodes": nodes})


def test_requires_every_node_field():
    incomplete = node("R", "ROOT")
    del incomplete["parent_node_id"]
    with pytest.raises(ValueError, match="parent_node_id"):
        tree.ReviewTree.model_validate({"nodes": [incomplete]})


def test_schema_lists_every_node_field_as_required():
    """The model server only skips optional fields, so none may be optional."""
    schema = tree.ReviewTree.model_json_schema()["$defs"]["TreeNode"]
    assert schema["required"] == list(schema["properties"])
