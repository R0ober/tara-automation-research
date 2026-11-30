import json
import sys
import unittest
from pathlib import Path

GENERATION = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GENERATION / "src"))

from tara_generation.agents.stage_1.tools import build_stage1_tools
from tara_generation.tools.item_definition import get_item_definition


class Stage1ToolsTest(unittest.TestCase):
    def test_tools_expose_only_the_lookup_argument(self):
        tools = build_stage1_tools({})
        schemas = {tool.name: tool.tool_call_schema.model_json_schema() for tool in tools}
        expected = {
            "list_item_elements": "kind",
            "inspect_item_element": "element_id",
            "get_related_elements": "element_id",
        }
        self.assertEqual(schemas.keys(), expected.keys())
        for name, argument in expected.items():
            with self.subTest(tool=name):
                self.assertEqual(list(schemas[name]["properties"]), [argument])
                self.assertEqual(schemas[name]["required"], [argument])

    def test_each_run_reads_its_own_item(self):
        architecture = GENERATION.parent / "shared/architecture"
        runs = {}
        for name in ("bbw", "ota-adas"):
            item = get_item_definition(architecture / name / "item-definition.json")
            runs[name] = {tool.name: tool for tool in build_stage1_tools(item)}

        for name, asset_id in (("bbw", "ASSET-BRK-01"), ("ota-adas", "ASSET-01")):
            with self.subTest(item=name):
                tools = runs[name]
                assets = tools["list_item_elements"].invoke({"kind": "assets"})
                self.assertIn(asset_id, [asset["id"] for asset in assets])
                reply = tools["inspect_item_element"].invoke({
                    "type": "tool_call", "name": "inspect_item_element",
                    "id": "inspect-1", "args": {"element_id": asset_id},
                })
                record = json.loads(reply.content)["record"]
                self.assertEqual(reply.tool_call_id, "inspect-1")
                self.assertEqual(record["asset_id"], asset_id)
                links = tools["get_related_elements"].invoke({"element_id": asset_id})
                self.assertIn(record["parent_component"], [link["target_id"] for link in links])
