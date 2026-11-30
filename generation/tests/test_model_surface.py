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
import sqlite3
from contextlib import closing, redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from langchain_core.messages import convert_to_openai_messages
from langchain_core.utils.function_calling import convert_to_openai_tool

from tara_generation.asset_identification.candidates import generate_candidate_inventory
from tara_generation.asset_identification.consolidate import consolidate
from tara_generation.asset_identification.propose import propose_assets
from tara_generation.config import ASSET_IDENTIFICATION_CHAT, THREAT_SCENARIO_CHAT, create_chat_model
from tara_generation.files import sha256_of_file
from tara_generation.threat_scenarios.batch import run_batch

from helpers import ARCHITECTURE, ScriptedModel, tool_call

GOLDEN = Path(__file__).parent / "golden" / "model_surface.json"


class RecordingModel(ScriptedModel):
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
    item = json.loads((ARCHITECTURE / "bbw" / "item-definition.json").read_bytes())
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
            tool_call("list_item_elements", "list", kind="components"),
            tool_call("inspect_item_element", "inspect-function", element_id="FUNC-BRK-03"),
            tool_call("get_related_elements", "related", element_id="COMP-EBCM"),
            tool_call("inspect_item_element", "inspect-component", element_id="COMP-EBCM"),
            tool_call("FunctionCandidates", "answer-1", candidates=[candidate]),
            tool_call("FunctionCandidates", "answer-2", candidates=[corrected]),
        ]
    )
    trace = io.StringIO()
    with redirect_stderr(trace):
        result = propose_assets(model, item, "FUNC-BRK-03")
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
            tool_call("inspect_item_element", "a", element_id="F1"),
            tool_call("FunctionCandidates", "b", candidates=[candidate]),
            tool_call("inspect_item_element", "c", element_id="F2"),
            tool_call("FunctionCandidates", "d", candidates=[]),
        ]
    )
    output = folder / "asset-candidates.json"
    with redirect_stderr(io.StringIO()):
        generate_candidate_inventory(model, item, output)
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
            tool_call(
                "Grouping",
                "group",
                groups=[
                    {"name": "Brake demand", "candidate_ids": ["F2:1", "F1:1"]},
                ],
            )
        ]
    )
    result = consolidate(model, json.dumps(inventory).encode())
    return {"requests": model.requests, "result": result}


def scenarios_surface(folder: Path):
    """A Stage 2 run that fails on a bad pointer, then resumes with the correction hint."""
    item = folder / "item-definition.json"
    item.write_bytes((ARCHITECTURE / "ota-adas" / "item-definition.json").read_bytes())
    item_id = json.loads(item.read_bytes())["item_definition"]["item_id"]

    inventory = folder / "consolidated-inventory.json"
    inventory.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "review_status": "unreviewed",
                "item_id": item_id,
                "input_sha256": sha256_of_file(item),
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
            tool_call("lookup_mitre", "mitre", keyword="spoof"),
            tool_call("AssetScenarios", "answer-1", scenarios=[scenario]),
        ]
    )
    second = record(
        [
            tool_call("inspect_item_element", "inspect", element_id="COMP-ADAS"),
            tool_call("AssetScenarios", "answer-2", scenarios=[fixed]),
        ]
    )
    runs = []
    checkpoint = None
    for name, model in (("first", first), ("second", second)):
        output = folder / name
        output.mkdir()
        with redirect_stderr(io.StringIO()), patch("sys.stdout", io.StringIO()):
            complete = run_batch(model, item, inventory, output, mitre, resume_from=checkpoint)
        checkpoint = output / "scenarios.db"
        runs.append(
            {
                "complete": complete,
                "requests": model.requests,
                "report": json.loads((output / "threat-scenarios.json").read_text(encoding="utf-8")),
            }
        )
    return runs


def model_settings_surface():
    env = {"OPENAI_BASE_URL": "http://127.0.0.1:8080/v1", "OPENAI_MODEL": "demo-model", "OPENAI_API_KEY": ""}
    settings = {}
    with patch.dict(os.environ, env):
        for name, chat_settings in (("proposal", ASSET_IDENTIFICATION_CHAT), ("scenarios", THREAT_SCENARIO_CHAT)):
            model = create_chat_model(chat_settings)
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
        return {
            "model_settings": model_settings_surface(),
            "propose": propose_surface(),
            "candidate_inventory": candidate_inventory_surface(root / "inventory"),
            "consolidate": consolidate_surface(),
            "scenarios": scenarios_surface(root / "scenarios"),
        }


def test_model_facing_surface_is_unchanged():
    surface = json.loads(json.dumps(build_surface(), sort_keys=True, default=str))
    if os.environ.get("UPDATE_GOLDEN"):
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(surface, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert surface == expected, "Something the model sees has changed. See this file's docstring."
