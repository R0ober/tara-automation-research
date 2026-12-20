import json

from tara_generation.llm import agent_tools


def test_tools_expose_only_the_lookup_argument():
    tools = agent_tools.build_item_tools({})
    schemas = {tool.name: tool.tool_call_schema.model_json_schema() for tool in tools}
    expected = {
        "list_item_elements": "kind",
        "inspect_item_element": "element_id",
        "get_related_elements": "element_id",
    }
    assert schemas.keys() == expected.keys()
    for name, argument in expected.items():
        assert list(schemas[name]["properties"]) == [argument]
        assert schemas[name]["required"] == [argument]


def test_each_run_reads_its_own_item(bbw_item, ota_item):
    for item, asset_id in ((bbw_item, "ASSET-BRK-01"), (ota_item, "ASSET-01")):
        tools = {tool.name: tool for tool in agent_tools.build_item_tools(item)}
        assets = tools["list_item_elements"].invoke({"kind": "assets"})
        assert asset_id in [asset["id"] for asset in assets]

        reply = tools["inspect_item_element"].invoke(
            {
                "type": "tool_call",
                "name": "inspect_item_element",
                "id": "inspect-1",
                "args": {"element_id": asset_id},
            }
        )
        record = json.loads(reply.content)["record"]
        assert reply.tool_call_id == "inspect-1"
        assert record["asset_id"] == asset_id

        links = tools["get_related_elements"].invoke({"element_id": asset_id})
        assert record["parent_component"] in [link["target_id"] for link in links]
