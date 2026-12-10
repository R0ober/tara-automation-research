"""Consistency and hallucination metrics over small hand-made run folders."""

import csv
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from generation.evaluation import metrics

ITEM = {
    "components": [
        {"component_id": "A", "interfaces": ["I-WAN", "I-AB"]},
        {"component_id": "B", "interfaces": ["I-AB", "I-BC"]},
        {"component_id": "C", "interfaces": ["I-BC"]},
    ],
    "interfaces": [
        {"interface_id": "I-WAN", "endpoints": ["A"]},
        {"interface_id": "I-AB", "endpoints": ["A", "B"]},
        {"interface_id": "I-BC", "endpoints": ["B", "C"]},
    ],
    "connections": [],
}


def node(node_id, parent, kind, order=0, component=None, entry=None):
    return (node_id, parent, kind, order, component, entry)


# ROOT -> AND[ OR[ A via WAN | B via AB ], C via BC ]: two paths, A->C is not a link.
TREE = [
    node("ROOT", None, "ROOT"),
    node("AND", "ROOT", "AND_GATE"),
    node("OR", "AND", "OR_GATE", 0),
    node("L1", "OR", "LEAF_EXPLOIT", 0, "A", "I-WAN"),
    node("L2", "OR", "LEAF_EXPLOIT", 1, "B", "I-AB"),
    node("L3", "AND", "LEAF_EXPLOIT", 1, "C", "I-BC"),
]


def write_run(experiment: Path, name: str, trees: dict[str, list[tuple]], failed: tuple[str, ...] = ()) -> None:
    run = experiment / name
    run.mkdir(parents=True)
    with closing(sqlite3.connect(run / "scenarios.db")) as db:
        db.execute("CREATE TABLE attack_tree_passes (threat_id TEXT, status TEXT)")
        db.execute(
            """CREATE TABLE attack_tree_nodes (threat_id TEXT, node_id TEXT, position INTEGER,
               parent_node_id TEXT, node_type TEXT, sequence_order INTEGER,
               component_id TEXT, entry_point TEXT)"""
        )
        for threat, nodes in trees.items():
            status = "failed" if threat in failed else "completed"
            db.execute("INSERT INTO attack_tree_passes VALUES (?, ?)", (threat, status))
            for position, (node_id, parent, kind, order, component, entry) in enumerate(nodes):
                db.execute(
                    "INSERT INTO attack_tree_nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (threat, node_id, position, parent, kind, order, component, entry),
                )
        db.commit()


def make_experiment(root: Path) -> Path:
    experiment = root / "item-x/stage3"
    (experiment / "base").mkdir(parents=True)
    (experiment / "base/item-definition.json").write_text(json.dumps(ITEM))
    return experiment


def as_dicts(nodes):
    keys = ("node_id", "parent_node_id", "node_type", "sequence_order", "component_id", "entry_point")
    return [dict(zip(keys, n, strict=True), position=i) for i, n in enumerate(nodes)]


def test_or_gives_alternatives_and_and_joins_in_sequence_order():
    paths, truncated = metrics.attack_paths(as_dicts(TREE))
    assert paths == [(("A", "I-WAN"), ("C", "I-BC")), (("B", "I-AB"), ("C", "I-BC"))]
    assert not truncated


def test_identical_runs_are_fully_consistent_and_different_paths_are_not(tmp_path):
    experiment = make_experiment(tmp_path)
    other = [*TREE[:3], node("L1", "OR", "LEAF_EXPLOIT", 0, "B", "I-AB"), TREE[5]]
    write_run(experiment, "run-01", {"T1": TREE, "T2": TREE})
    write_run(experiment, "run-02", {"T1": TREE, "T2": other})
    write_run(experiment, "run-03", {"T1": TREE, "T2": TREE}, failed=("T2",))

    rows = {(r["threat_id"], r["run_a"], r["run_b"]): r for r in metrics.consistency(experiment)}

    assert rows[("T1", "run-01", "run-02")]["path_jaccard"] == 1.0
    assert rows[("T2", "run-01", "run-02")]["path_jaccard"] == 0.5  # 1 shared path of 2
    assert rows[("T2", "run-01", "run-02")]["step_jaccard"] == round(2 / 3, 4)
    assert ("T2", "run-01", "run-03") not in rows  # Failed trees are left out.
    assert rows[("T1", "run-01", "run-02")]["item"] == "item-x"


def test_a_step_between_unlinked_components_is_a_hallucination(tmp_path):
    experiment = make_experiment(tmp_path)
    write_run(experiment, "run-01", {"T1": TREE})

    [row] = metrics.hallucination(experiment)

    assert row["transitions"] == 2
    assert row["invalid_transitions"] == 1
    assert row["invalid_examples"] == "A -> C (I-BC)"
    assert row["unknown_components"] == row["undeclared_entry_points"] == 0


def test_strict_check_needs_the_shared_interface_as_entry_point(tmp_path):
    experiment = make_experiment(tmp_path)
    tree = [
        node("ROOT", None, "ROOT"),
        node("AND", "ROOT", "AND_GATE"),
        node("L1", "AND", "LEAF_EXPLOIT", 0, "A", "I-WAN"),
        node("L2", "AND", "LEAF_EXPLOIT", 1, "B", "I-BC"),  # Linked to A, but not through I-BC.
    ]
    write_run(experiment, "run-01", {"T1": tree})

    [row] = metrics.hallucination(experiment)

    assert (row["invalid_transitions"], row["invalid_transitions_strict"]) == (0, 1)


def test_cli_writes_one_csv_per_check(tmp_path):
    experiment = make_experiment(tmp_path / "runs")
    write_run(experiment, "run-01", {"T1": TREE})
    write_run(experiment, "run-02", {"T1": TREE})

    assert metrics.main(["all", "--runs-root", str(tmp_path / "runs"), "--out", str(tmp_path / "out")]) == 0

    with (tmp_path / "out/consistency.csv").open() as handle:
        assert len(list(csv.DictReader(handle))) == 1
    with (tmp_path / "out/hallucination.csv").open() as handle:
        assert len(list(csv.DictReader(handle))) == 2
