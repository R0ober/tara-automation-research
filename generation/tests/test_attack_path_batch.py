"""Exercises Stage 3 with a scripted model and a real Stage 2 database."""

import json
import sqlite3
from unittest.mock import patch

import pytest

from tara_generation.attack_path import batch, tree
from tara_generation.threat_scenarios import prepare, scenario_store

import helpers


def test_stage3_uses_stage2_context_and_saves_a_tree(tmp_path):
    item, inventory = helpers.write_stage2_inputs(tmp_path, asset_names=("A",))
    database = tmp_path / "scenarios.db"
    prepare.prepare_database(item, inventory, database)
    with scenario_store.ScenarioStore.open(database) as store:
        store.save_scenarios(
            "A",
            [
                scenario_store.NewScenario(
                    "Loss of function",
                    ["A-claim"],
                    [],
                    [("/assets/0/damage_scenarios/0", "Can cause crash")],
                    ["Unverified condition"],
                )
            ],
        )
    answer = tree.ReviewTree.model_validate(
        {
            "nodes": [
                helpers.tree_node("R", "ROOT"),
                helpers.tree_node("G", "OR_GATE", "R"),
                helpers.tree_node(
                    "L",
                    "LEAF_EXPLOIT",
                    "G",
                    evidence={"element_id": "F", "pointer": "/item_definition/functions/0"},
                    feasibility={"feasibility_rating": "Low", "rationale": "Example"},
                ),
            ]
        }
    )
    captured = {}

    class Agent:
        def invoke(self, payload, config):
            captured.update(json.loads(payload["messages"][0]["content"]))
            return {"structured_response": answer}

    with patch("tara_generation.attack_path.produce.structured.create_structured_agent", return_value=Agent()):
        assert batch.run_batch(object(), item, database, tmp_path / "attack-trees.json")
    assert captured["requirements"][0]["evidence"][0]["pointer"] == "/item_definition/functions/0"
    assert captured["damage_links"][0]["rationale"] == "Can cause crash"
    assert captured["assumptions"] == ["Unverified condition"]
    result = json.loads((tmp_path / "attack-trees.json").read_text())
    assert result["threat_scenarios"][0]["attack_tree"]["nodes"][2]["feasibility"]["feasibility_rating"] == "Low"
    with scenario_store.ScenarioStore.open(database) as store:
        assert store.db.execute("SELECT status FROM attack_tree_passes").fetchone()[0] == "completed"


def stored_run(tmp_path):
    item, inventory = helpers.write_stage2_inputs(tmp_path, asset_names=("A",))
    database = tmp_path / "scenarios.db"
    prepare.prepare_database(item, inventory, database)
    with scenario_store.ScenarioStore.open(database) as store:
        store.save_scenarios("A", [scenario_store.NewScenario("Loss of function", ["A-claim"], [], [], [])])
        store.prepare_attack_trees()
        (threat_id,) = [row[0] for row in store.db.execute("SELECT threat_id FROM threat_scenarios")]
    return database, threat_id


def test_saved_tree_round_trips_through_columns_with_child_before_parent(tmp_path):
    database, threat_id = stored_run(tmp_path)
    answer = tree.ReviewTree.model_validate(
        {
            "nodes": [
                helpers.tree_node(
                    "L",
                    "LEAF_EXPLOIT",
                    "G",
                    evidence={"element_id": "F", "pointer": "/item_definition/functions/0"},
                    feasibility={"feasibility_rating": "Very low", "rationale": "Hard"},
                    assumptions=["The bus is reachable."],
                ),
                helpers.tree_node("G", "AND_GATE", "R"),
                helpers.tree_node("R", "ROOT"),
            ]
        }
    )
    with scenario_store.ScenarioStore.open(database) as store:
        store.save_attack_tree(threat_id, [node.model_dump() for node in answer.nodes])
        loaded = store.load_attack_tree(threat_id)
        row = store.db.execute("SELECT feasibility_rating, assumptions_json FROM attack_tree_nodes WHERE node_id='L'")
        assert tuple(row.fetchone()) == ("Very low", '["The bus is reachable."]')
    assert tree.ReviewTree.model_validate({"nodes": loaded}) == answer


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"feasibility": None}, "CHECK constraint"),
        ({"parent_node_id": "missing"}, "FOREIGN KEY constraint"),
    ],
)
def test_database_rejects_trees_that_skip_validation(tmp_path, change, error):
    database, threat_id = stored_run(tmp_path)
    root = helpers.tree_node("R", "ROOT")
    leaf = helpers.tree_node(
        "L", "LEAF_EXPLOIT", "R", feasibility={"feasibility_rating": "Low", "rationale": "Example"}
    )
    nodes = [tree.TreeNode.model_validate(node).model_dump() for node in (root, leaf)]
    nodes[1].update(change)
    with scenario_store.ScenarioStore.open(database) as store:
        with pytest.raises(sqlite3.IntegrityError, match=error):
            store.save_attack_tree(threat_id, nodes)
        assert store.load_attack_tree(threat_id) == []
        assert not store.attack_tree_completed(threat_id)
