from tara_generation.item import lookup
from tara_generation.path_review import check_references

import helpers


def test_accepts_component_instance_and_parent_record_citation():
    item = lookup.load_item_definition(helpers.BBW_ITEM)
    component = lookup.inspect_item_element(item, "COMP-EMBA")
    tree = check_references.TreeReferences.model_validate({"nodes": [{
        "node_id": "N1",
        "component_id": "COMP-EMBA-FL",
        "evidence": {"element_id": "COMP-EMBA", "pointer": component["pointer"] + "/instances/0/instance_id"},
    }]})
    assert check_references.check_references(item, tree) == []


def test_reports_each_invalid_reference_against_its_node():
    item = lookup.load_item_definition(helpers.BBW_ITEM)
    tree = check_references.TreeReferences.model_validate({"nodes": [
        {"node_id": "N1", "component_id": "FUNC-BRK-01"},
        {"node_id": "N2", "evidence": {"element_id": "COMP-BPSU", "pointer": "/assets/0"}},
        {"node_id": "N3", "evidence": {"element_id": "MISSING", "pointer": "/components/0"}},
        {"node_id": "N4", "evidence": {"element_id": "COMP-BPSU", "pointer": "/components/0/missing"}},
    ]})
    problems = check_references.check_references(item, tree)
    assert [problem.split(":")[0] for problem in problems] == ["N1", "N2", "N3", "N4"]
