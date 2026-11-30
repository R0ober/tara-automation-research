import pytest

from tara_generation.errors import ElementLookupError
from tara_generation.item.lookup import (
    ID_FIELDS,
    get_related_elements,
    inspect_item_element,
    list_item_elements,
)


def resolve_by_hand(document, pointer):
    """Follows a JSON Pointer without the library, to cross-check lookups."""
    value = document
    for key in pointer.split("/")[1:]:
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


@pytest.mark.parametrize("item_name", ["bbw_item", "ota_item"])
@pytest.mark.parametrize("kind", list(ID_FIELDS))
def test_list_and_inspect_point_to_the_same_source_record(request, item_name, kind):
    item = request.getfixturevalue(item_name)
    summaries = list_item_elements(item, kind)
    assert summaries
    for summary in summaries:
        detail = inspect_item_element(item, summary["id"])
        assert detail["kind"] == kind
        assert detail["pointer"] == summary["pointer"]
        assert detail["record"] == resolve_by_hand(item, detail["pointer"])


def test_asset_links_point_to_declared_values_in_both_directions(ota_item):
    links = get_related_elements(ota_item, "ASSET-03")
    assert {(link["field"], link["target_id"], link["pointer"]) for link in links} == {
        ("parent_component", "COMP-TCU", "/assets/2/parent_component"),
        ("associated_connections", "CONN-01", "/assets/2/associated_connections/0"),
        ("damage_scenarios", "DS-03", "/assets/2/damage_scenarios/0/damage_id"),
    }
    for link in links:
        assert link in get_related_elements(ota_item, link["target_id"])


def test_interface_without_connection_still_has_an_endpoint(bbw_item):
    links = get_related_elements(bbw_item, "INT-SWD-HEADER")
    outgoing = [link for link in links if link["source_id"] == "INT-SWD-HEADER"]
    assert [(link["field"], link["target_id"]) for link in outgoing] == [("endpoints", "COMP-BPSU")]
    assert get_related_elements(bbw_item, "FUNC-BRK-01") == []


def test_invalid_lookup_is_distinct_from_an_empty_collection(bbw_item, ota_item):
    assert list_item_elements({"item_definition": {}}, "assets") == []
    with pytest.raises(ElementLookupError, match="Unknown kind"):
        list_item_elements(ota_item, "typo")
    with pytest.raises(ElementLookupError, match="Unknown element ID"):
        get_related_elements(bbw_item, "missing")
    duplicate = {"item_definition": {}, "assets": [{"asset_id": "A"}, {"asset_id": "A"}]}
    with pytest.raises(ElementLookupError, match="Ambiguous element ID"):
        inspect_item_element(duplicate, "A")
