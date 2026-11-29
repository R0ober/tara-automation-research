import sys
import unittest
from pathlib import Path

GENERATION = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GENERATION / "src"))

from tara_generation.tools.item_definition import (
    get_item_definition,
    get_related_elements,
    inspect_item_element,
    list_item_elements,
)


class ItemDefinitionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        architecture = GENERATION.parent / "shared" / "architecture"
        cls.bbw = get_item_definition(architecture / "bbw/item-definition.json")
        cls.ota = get_item_definition(architecture / "ota-adas/item-definition.json")

    def test_list_and_inspect_point_to_the_same_source_record(self):
        for item in (self.bbw, self.ota):
            for kind in ("functions", "components", "connections", "interfaces", "assets",
                         "damage_scenarios", "external_actors"):
                with self.subTest(item=item["item_definition"]["item_id"], kind=kind):
                    summaries = list_item_elements(item, kind)
                    self.assertTrue(summaries)
                    for summary in summaries:
                        detail = inspect_item_element(item, summary["id"])
                        self.assertEqual(detail["kind"], kind)
                        self.assertEqual(detail["pointer"], summary["pointer"])
                        record = item
                        for key in detail["pointer"].split("/")[1:]:
                            record = record[int(key)] if isinstance(record, list) else record[key]
                        self.assertEqual(detail["record"], record)

    def test_asset_links_point_to_declared_values_in_both_directions(self):
        links = get_related_elements(self.ota, "ASSET-03")
        self.assertEqual(
            {(link["field"], link["target_id"], link["pointer"]) for link in links},
            {("parent_component", "COMP-TCU", "/assets/2/parent_component"),
             ("associated_connections", "CONN-01", "/assets/2/associated_connections/0"),
             ("damage_scenarios", "DS-03", "/assets/2/damage_scenarios/0/damage_id")},
        )
        for link in links:
            self.assertIn(link, get_related_elements(self.ota, link["target_id"]))

    def test_bbw_interface_without_connection_still_has_an_endpoint(self):
        links = get_related_elements(self.bbw, "INT-SWD-HEADER")
        outgoing = [link for link in links if link["source_id"] == "INT-SWD-HEADER"]
        self.assertEqual([(link["field"], link["target_id"]) for link in outgoing],
                         [("endpoints", "COMP-BPSU")])
        self.assertEqual(get_related_elements(self.bbw, "FUNC-BRK-01"), [])

    def test_invalid_lookup_is_distinct_from_an_empty_collection(self):
        self.assertEqual(list_item_elements({"item_definition": {}}, "assets"), [])
        with self.assertRaisesRegex(ValueError, "Unknown kind"):
            list_item_elements(self.ota, "typo")
        with self.assertRaisesRegex(ValueError, "Unknown element ID"):
            get_related_elements(self.bbw, "missing")
        duplicate = {"item_definition": {}, "assets": [{"asset_id": "A"}, {"asset_id": "A"}]}
        with self.assertRaisesRegex(ValueError, "Ambiguous element ID"):
            inspect_item_element(duplicate, "A")
