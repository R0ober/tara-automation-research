"""Freeze everything the language model sees, and the files each job writes.

Why this test exists
--------------------
The agents' behaviour depends only on what we send to the model: prompts, tool
names and descriptions, response schemas, tool results and retry messages.
This test runs every agent with a scripted fake model, records each request the
model would receive, and compares it with ``golden/model_surface.json``.

If this test fails, you changed something the model can see. That may be fine,
but it is a behaviour change, not a refactor. Check the diff, and only then
regenerate the golden file:

    UPDATE_GOLDEN=1 python -m pytest generation/tests/test_model_surface.py
"""

import io
import json
import os
import shutil
import sqlite3
from contextlib import closing, redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from langchain_core.messages import convert_to_openai_messages
from langchain_core.utils.function_calling import convert_to_openai_tool

from tara_generation import config, files
from tara_generation.asset_identification import candidates, consolidate, propose
from tara_generation.attack_path import batch as attack_path_batch
from tara_generation.threat_scenarios import batch

import helpers

GOLDEN = Path(__file__).parent / "golden" / "model_surface.json"


class RecordingModel(helpers.ScriptedModel):
    """A scripted model that also records every request it receives."""

    requests: list = []
    bound_tools: list = []
    bind_options: dict = {}

    def bind_tools(self, tools, **kwargs):
        self.bound_tools = [convert_to_openai_tool(tool) for tool in tools]
        self.bind_options = {key: repr(value) for key, value in sorted(kwargs.items())}
        return self

    def _generate(self, messages, *args, **kwargs):
        self.requests.append(
            {
                "tools": self.bound_tools,
                "bind_options": self.bind_options,
                "messages": convert_to_openai_messages(messages),
            }
        )
        return super()._generate(messages, *args, **kwargs)


def record(replies):
    return RecordingModel(messages=iter(replies), requests=[])


def propose_surface():
    """A Stage 1 pass that uses every tool, cites a wrong field, and corrects it."""
    item = json.loads((helpers.ARCHITECTURE / "bbw" / "item-definition.json").read_bytes())
    prefix = "/components/3/hosted_software"
    field = "security_configuration/secoc_freshness_counter_enabled"
    candidate = {
        "name": "Freshness counter",
        "security_property": "Integrity",
        "justification": "A replayed brake command would bypass the freshness check.",
        "evidence": [{"element_id": "COMP-EBCM", "pointer": f"{prefix}/0/{field}"}],
    }
    corrected = dict(candidate, evidence=[{"element_id": "COMP-EBCM", "pointer": f"{prefix}/1/{field}"}])
    model = record(
        [
            helpers.tool_call("list_item_elements", "list", kind="components"),
            helpers.tool_call("inspect_item_element", "inspect-function", element_id="FUNC-BRK-03"),
            helpers.tool_call("get_related_elements", "related", element_id="COMP-EBCM"),
            helpers.tool_call("inspect_item_element", "inspect-component", element_id="COMP-EBCM"),
            helpers.tool_call("FunctionCandidates", "answer-1", candidates=[candidate]),
            helpers.tool_call("FunctionCandidates", "answer-2", candidates=[corrected]),
        ]
    )
    trace = io.StringIO()
    with redirect_stderr(trace):
        result = propose.propose_assets(model, item, "FUNC-BRK-03")
    events = [json.loads(line)["event"] for line in trace.getvalue().splitlines() if line.startswith("{")]
    return {"requests": model.requests, "result": result, "trace_events": events}


def candidate_inventory_surface(folder: Path):
    """The candidate inventory file written for a small item."""
    item = folder / "item.json"
    item.write_text(
        json.dumps(
            {
                "item_definition": {
                    "item_id": "DEMO",
                    "functions": [
                        {"function_id": "F1", "name": "Read speed"},
                        {"function_id": "F2", "name": "Show speed"},
                    ],
                }
            }
        )
    )
    candidate = {
        "name": "Speed",
        "security_property": "Integrity",
        "justification": "Shown to the driver.",
        "evidence": [{"element_id": "F1", "pointer": "/item_definition/functions/0/name"}],
    }
    model = record(
        [
            helpers.tool_call("inspect_item_element", "a", element_id="F1"),
            helpers.tool_call("FunctionCandidates", "b", candidates=[candidate]),
            helpers.tool_call("inspect_item_element", "c", element_id="F2"),
            helpers.tool_call("FunctionCandidates", "d", candidates=[]),
        ]
    )
    output = folder / "asset-candidates.json"
    with redirect_stderr(io.StringIO()):
        candidates.generate_candidate_inventory(model, item, output)
    return {"file": output.read_text(encoding="utf-8")}


def consolidate_surface():
    inventory = {
        "schema_version": 1,
        "item_id": "ITEM",
        "input_sha256": "a" * 64,
        "functions": [
            {
                "function_id": function_id,
                "status": "completed",
                "candidates": [
                    {
                        "candidate_id": f"{function_id}:1",
                        "name": "Demand",
                        "security_property": prop,
                        "justification": f"Used by {function_id}",
                        "evidence": [{"element_id": "C1", "pointer": "/components/0"}],
                    }
                ],
            }
            for function_id, prop in [("F1", "Integrity"), ("F2", "Authenticity")]
        ],
    }
    model = record(
        [
            helpers.tool_call(
                "Grouping",
                "group",
                groups=[
                    {"name": "Brake demand", "candidate_ids": ["F2:1", "F1:1"]},
                ],
            )
        ]
    )
    result = consolidate.consolidate(model, json.dumps(inventory).encode())
    return {"requests": model.requests, "result": result}


def scenarios_surface(folder: Path):
    """A Stage 2 run that fails on a bad pointer, then resumes with the correction hint."""
    item = folder / "item-definition.json"
    item.write_bytes((helpers.ARCHITECTURE / "ota-adas" / "item-definition.json").read_bytes())
    item_id = json.loads(item.read_bytes())["item_definition"]["item_id"]

    inventory = folder / "consolidated-inventory.json"
    inventory.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "review_status": "unreviewed",
                "item_id": item_id,
                "input_sha256": files.sha256_of_file(item),
                "candidate_inventory_sha256": "b" * 64,
                "assets": [
                    {
                        "asset_id": "OTA:asset:FUNC-01:1",
                        "name": "Braking request",
                        "requirements": [
                            {
                                "function_id": "FUNC-01",
                                "source_candidate_id": "FUNC-01:1",
                                "security_property": "integrity",
                                "rationale": "A forged request causes unwanted braking.",
                                "evidence": [{"element_id": "COMP-ADAS", "pointer": "/components/1/role"}],
                            }
                        ],
                    }
                ],
            }
        )
    )
    mitre = folder / "mitre.db"
    with closing(sqlite3.connect(mitre)) as db, db:
        db.execute("CREATE TABLE techniques (attack_id, domain, name, tactics, platforms, description)")
        db.execute(
            "INSERT INTO techniques VALUES ('T0001', 'ICS', 'Spoof Reporting Message', 'evasion', "
            "'Control Server', 'Adversaries may spoof brake messages.')"
        )

    scenario = {
        "description": "A forged deceleration request reaches the braking controller.",
        "requirement_ids": ["FUNC-01:1"],
        "evidence": [{"element_id": "COMP-ADAS", "pointer": "/components/1/rolee"}],
        "damage_links": [{"pointer": "/assets/0/damage_scenarios/0", "rationale": "Unwanted braking."}],
        "assumptions": ["The CAN bus is reachable."],
    }
    fixed = dict(scenario, evidence=[{"element_id": "COMP-ADAS", "pointer": "/components/1/role"}])
    first = record(
        [
            helpers.tool_call("lookup_mitre", "mitre", keyword="spoof"),
            helpers.tool_call("AssetScenarios", "answer-1", scenarios=[scenario]),
        ]
    )
    second = record(
        [
            helpers.tool_call("inspect_item_element", "inspect", element_id="COMP-ADAS"),
            helpers.tool_call("AssetScenarios", "answer-2", scenarios=[fixed]),
        ]
    )
    runs = []
    checkpoint = None
    for name, model in (("first", first), ("second", second)):
        output = folder / name
        output.mkdir()
        with redirect_stderr(io.StringIO()), patch("sys.stdout", io.StringIO()):
            complete = batch.run_batch(model, item, inventory, output, mitre, resume_from=checkpoint)
        checkpoint = output / "scenarios.db"
        runs.append(
            {
                "complete": complete,
                "requests": model.requests,
                "report": json.loads((output / "threat-scenarios.json").read_text(encoding="utf-8")),
            }
        )
    return runs


def attack_paths_surface(folder: Path, stage2_database: Path):
    """A Stage 3 run that fails on an undeclared entry point, then retries the threat and completes."""
    item = folder / "item-definition.json"
    item.write_bytes((helpers.ARCHITECTURE / "ota-adas" / "item-definition.json").read_bytes())
    database = folder / "scenarios.db"
    shutil.copyfile(stage2_database, database)

    def nodes(entry_point):
        return [
            helpers.tree_node("R", "ROOT", description="Forged deceleration request reaches the brakes."),
            helpers.tree_node("G", "AND_GATE", "R", description="Reach and forge."),
            helpers.tree_node(
                "L",
                "LEAF_EXPLOIT",
                "G",
                description="Inject a request on the ADAS link.",
                component_id="COMP-CGW",
                entry_point=entry_point,
                evidence={"element_id": "COMP-CGW", "pointer": "/components/3/interfaces"},
                feasibility={"feasibility_rating": "Medium", "rationale": "Needs physical bus access."},
                assumptions=["The attacker can reach the ADAS request link."],
            ),
        ]

    first = record(
        [
            helpers.tool_call("inspect_item_element", "inspect", element_id="COMP-CGW"),
            helpers.tool_call("ReviewTree", "answer-1", nodes=nodes("INT-WIFI-AP")),
        ]
    )
    second = record([helpers.tool_call("ReviewTree", "answer-2", nodes=nodes("INT-ADAS-REQUEST"))])
    runs = []
    for name, model in (("first", first), ("second", second)):
        report = folder / f"{name}-attack-trees.json"
        with redirect_stderr(io.StringIO()), patch("sys.stdout", io.StringIO()):
            complete = attack_path_batch.run_batch(model, item, database, report)
        runs.append(
            {
                "complete": complete,
                "requests": model.requests,
                "report": json.loads(report.read_text(encoding="utf-8")),
            }
        )
    return runs


def model_settings_surface():
    env = {"OPENAI_BASE_URL": "http://127.0.0.1:8080/v1", "OPENAI_MODEL": "demo-model", "OPENAI_API_KEY": ""}
    settings = {}
    with patch.dict(os.environ, env):
        for name, chat_settings in (
            ("proposal", config.ASSET_IDENTIFICATION_CHAT),
            ("scenarios", config.THREAT_SCENARIO_CHAT),
            ("attack_paths", config.ATTACK_PATH_CHAT),
        ):
            model = config.create_chat_model(chat_settings)
            settings[name] = {
                "model": model.model_name,
                "base_url": model.openai_api_base,
                "temperature": model.temperature,
                "timeout": model.request_timeout,
                "max_tokens": model.max_tokens,
                "max_retries": model.max_retries,
                "api_key": model.openai_api_key.get_secret_value(),
            }
    return settings


def build_surface():
    with TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "inventory").mkdir()
        (root / "scenarios").mkdir()
        (root / "attack_paths").mkdir()
        scenarios = scenarios_surface(root / "scenarios")
        return {
            "model_settings": model_settings_surface(),
            "propose": propose_surface(),
            "candidate_inventory": candidate_inventory_surface(root / "inventory"),
            "consolidate": consolidate_surface(),
            "scenarios": scenarios,
            "attack_paths": attack_paths_surface(root / "attack_paths", root / "scenarios" / "second" / "scenarios.db"),
        }


def test_model_facing_surface_is_unchanged():
    surface = json.loads(json.dumps(build_surface(), sort_keys=True, default=str))
    if os.environ.get("UPDATE_GOLDEN"):
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(surface, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert surface == expected, "Something the model sees has changed. See this file's docstring."
