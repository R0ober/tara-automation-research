from tara_generation.attack_path import tree as tree_format
from tara_generation.item import lookup

import helpers


def leaf(node_id, **fields):
    feasibility = {"feasibility_rating": "Low", "rationale": "Example"}
    return helpers.tree_node(node_id, "LEAF_EXPLOIT", "G", feasibility=feasibility, **fields)


def build(*leaves):
    root = helpers.tree_node("R", "ROOT")
    gate = helpers.tree_node("G", "OR_GATE", "R")
    return tree_format.ReviewTree.model_validate({"nodes": [root, gate, *leaves]})


def test_accepts_component_instance_entry_point_and_parent_record_citation():
    item = lookup.load_item_definition(helpers.BBW_ITEM)
    component = lookup.inspect_item_element(item, "COMP-EMBA")
    tree = build(
        leaf(
            "N1",
            component_id="COMP-EMBA-FL",
            entry_point="INT-CANFD-ACTUATOR",
            evidence={"element_id": "COMP-EMBA", "pointer": component["pointer"] + "/instances/0/instance_id"},
        )
    )
    assert tree_format.check_references(item, tree) == []


def test_reports_each_invalid_reference_against_its_node():
    item = lookup.load_item_definition(helpers.BBW_ITEM)
    tree = build(
        leaf("N1", component_id="FUNC-BRK-01"),
        leaf("N2", evidence={"element_id": "COMP-BPSU", "pointer": "/assets/0"}),
        leaf("N3", evidence={"element_id": "MISSING", "pointer": "/components/0"}),
        leaf("N4", evidence={"element_id": "COMP-BPSU", "pointer": "/components/0/missing"}),
        leaf("N5", component_id="COMP-EMBA", entry_point="INT-BLE-DIAG"),
        leaf("N6", entry_point="INT-BLE-DIAG"),
    )
    problems = tree_format.check_references(item, tree)
    assert [problem.split(":")[0] for problem in problems] == ["N1", "N2", "N3", "N4", "N5", "N6"]
