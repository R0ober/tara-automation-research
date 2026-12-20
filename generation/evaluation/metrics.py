"""Automatic metrics over the repeat-run folders.

Two checks, each writing one CSV:

  consistency    Jaccard similarity of the attack paths of the same threat in
                 every pair of runs of an experiment (Lucas).
  hallucination  Topological validity: is every step-to-step transition in an
                 attack path physically possible in the item definition (Lucas).

Run from the repository root:

    python3 -m generation.evaluation.metrics consistency --runs-root generation/evaluation/runs
    python3 -m generation.evaluation.metrics hallucination --runs-root generation/evaluation/runs/bbw

Every experiment folder under --runs-root (a folder holding run-NN folders) is
measured. Only trees whose status is "completed" count. Stdlib only, so it runs
without the pipeline's virtualenv; the notebook next to this file plots the CSVs.

Attack paths
------------
A tree is expanded into the ways it can reach its ROOT: an OR_GATE gives one
path per child, an AND_GATE joins its children's paths in sequence_order (every
combination). A path is the ordered list of its leaves' (component_id,
entry_point) steps; the free text is ignored, so two runs that describe the
same steps in other words count as the same path.
"""

from __future__ import annotations

import argparse
import csv
import itertools
import json
import re
import sqlite3
import sys
from collections.abc import Iterable
from pathlib import Path

RUN_NAME = re.compile(r"^run-\d+$")
DEFAULT_OUT = Path(__file__).resolve().parent / "results"
# A tree with nested AND gates can multiply out to very many paths. Paths past
# this many are dropped and the row says so (paths_truncated).
MAX_PATHS = 5000
NONE = "-"  # Stands in for a missing component_id or entry_point in a step.

Step = tuple[str, str]
Path_ = tuple[Step, ...]


# ---------------------------------------------------------------- loading runs


def find_experiments(root: Path) -> list[Path]:
    """Every folder under root (root included) that holds run-NN folders."""
    found = [root] if _has_runs(root) else []
    found += sorted(p for p in root.rglob("*") if p.is_dir() and not p.name.startswith(".") and _has_runs(p))
    return found


def _has_runs(folder: Path) -> bool:
    return any(child.is_dir() and RUN_NAME.match(child.name) for child in folder.iterdir())


def run_folders(experiment: Path) -> list[Path]:
    return sorted(p for p in experiment.iterdir() if RUN_NAME.match(p.name) and (p / "scenarios.db").is_file())


def item_definition(run: Path) -> dict:
    """A full run has its own item; a stage3 run shares the experiment's base."""
    for candidate in (run / "item-definition.json", run.parent / "base" / "item-definition.json"):
        if candidate.is_file():
            return json.loads(candidate.read_text())
    raise FileNotFoundError(f"No item-definition.json for {run}")


def load_trees(run: Path) -> dict[str, list[dict]]:
    """threat_id -> its nodes, for completed trees only."""
    db = sqlite3.connect(f"file:{run / 'scenarios.db'}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "attack_tree_nodes" not in tables:
            return {}
        rows = db.execute(
            """SELECT n.* FROM attack_tree_nodes n
               JOIN attack_tree_passes p USING (threat_id)
               WHERE p.status = 'completed'
               ORDER BY n.threat_id, n.position"""
        ).fetchall()
    finally:
        db.close()
    trees: dict[str, list[dict]] = {}
    for row in rows:
        trees.setdefault(row["threat_id"], []).append(dict(row))
    return trees


def labels(experiment: Path) -> dict[str, str]:
    """ota-adas/stage3 -> item ota-adas, mode stage3."""
    return {"item": experiment.parent.name, "mode": experiment.name}


# ------------------------------------------------------------- attack paths


def step(node: dict) -> Step:
    return (node["component_id"] or NONE, node["entry_point"] or NONE)


def attack_paths(nodes: list[dict]) -> tuple[list[Path_], bool]:
    """The tree's attack paths, and whether MAX_PATHS cut the list short."""
    children: dict[str | None, list[dict]] = {}
    for node in nodes:
        children.setdefault(node["parent_node_id"], []).append(node)
    for siblings in children.values():
        siblings.sort(key=lambda n: (n["sequence_order"], n["position"]))
    truncated = False

    def expand(node: dict, seen: frozenset[str]) -> list[Path_]:
        nonlocal truncated
        if node["node_id"] in seen:  # A cycle; the store should never hold one.
            return []
        seen = seen | {node["node_id"]}
        kids = children.get(node["node_id"], [])
        if node["node_type"] == "LEAF_EXPLOIT":
            return [(step(node),)]
        if node["node_type"] == "AND_GATE":
            paths: list[Path_] = [()]
            for kid in kids:
                options = expand(kid, seen)
                if not options:
                    continue
                paths = [a + b for a, b in itertools.product(paths, options)]
                if len(paths) > MAX_PATHS:
                    paths, truncated = paths[:MAX_PATHS], True
            return [p for p in paths if p]
        # ROOT and OR_GATE: each child is an alternative.
        paths = [p for kid in kids for p in expand(kid, seen)]
        if len(paths) > MAX_PATHS:
            paths, truncated = paths[:MAX_PATHS], True
        return paths

    roots = [n for n in nodes if n["parent_node_id"] is None]
    paths = [p for root in roots for p in expand(root, frozenset())]
    return list(dict.fromkeys(paths)), truncated


def leaves(nodes: list[dict]) -> list[dict]:
    return [n for n in nodes if n["node_type"] == "LEAF_EXPLOIT"]


def jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


# ---------------------------------------------------------------- consistency

CONSISTENCY_FIELDS = [
    "item", "mode", "threat_id", "run_a", "run_b",
    "path_jaccard", "step_jaccard", "paths_a", "paths_b", "paths_truncated",
]  # fmt: skip


def consistency(experiment: Path) -> Iterable[dict]:
    """One row per threat per pair of runs that both completed its tree.

    path_jaccard compares whole ordered paths; step_jaccard compares only the
    set of (component, entry point) steps, a looser view of the same tree.
    """
    runs = {run.name: load_trees(run) for run in run_folders(experiment)}
    expanded = {name: {threat: attack_paths(nodes) for threat, nodes in trees.items()} for name, trees in runs.items()}
    threats = sorted({t for trees in runs.values() for t in trees})
    for threat in threats:
        having = [name for name in sorted(runs) if threat in runs[name]]
        for a, b in itertools.combinations(having, 2):
            paths_a, cut_a = expanded[a][threat]
            paths_b, cut_b = expanded[b][threat]
            steps_a = {step(n) for n in leaves(runs[a][threat])}
            steps_b = {step(n) for n in leaves(runs[b][threat])}
            yield {
                **labels(experiment),
                "threat_id": threat,
                "run_a": a,
                "run_b": b,
                "path_jaccard": round(jaccard(set(paths_a), set(paths_b)), 4),
                "step_jaccard": round(jaccard(steps_a, steps_b), 4),
                "paths_a": len(paths_a),
                "paths_b": len(paths_b),
                "paths_truncated": cut_a or cut_b,
            }


# -------------------------------------------------------------- hallucination

HALLUCINATION_FIELDS = [
    "item", "mode", "run", "threat_id", "paths", "paths_truncated", "leaves",
    "unknown_components", "undeclared_entry_points", "unanchored_leaves",
    "transitions", "invalid_transitions", "invalid_transitions_strict", "invalid_examples",
]  # fmt: skip


class Topology:
    """Which components can reach which, from the item definition's interfaces."""

    def __init__(self, item: dict) -> None:
        self.components = {c["component_id"]: set(c.get("interfaces") or []) for c in item.get("components", [])}
        self.endpoints = {i["interface_id"]: set(i.get("endpoints") or []) for i in item.get("interfaces", [])}
        # Also use the connections, in case an interface is missing its endpoints.
        self.linked: set[frozenset[str]] = set()
        for connection in item.get("connections", []):
            pair = frozenset((connection.get("source_component"), connection.get("target_component")))
            if len(pair) == 2 and pair <= set(self.components):
                self.linked.add(pair)
        for members in self.endpoints.values():
            for a, b in itertools.combinations(sorted(members), 2):
                self.linked.add(frozenset((a, b)))

    def adjacent(self, a: str, b: str) -> bool:
        """Lenient: the same component, or the two share a link."""
        return a == b or frozenset((a, b)) in self.linked

    def via_entry_point(self, a: str, b: str, entry_point: str) -> bool:
        """Strict: the next step enters b through an interface that a is also on."""
        return a == b or {a, b} <= self.endpoints.get(entry_point, set())


def hallucination(experiment: Path) -> Iterable[dict]:
    """One row per completed tree.

    A transition is two consecutive steps of an attack path. It is invalid when
    the attacker moves to another component that the first one has no link to
    (invalid_transitions), or, stricter, when the second step's entry point is
    not an interface the two components share (invalid_transitions_strict).
    Steps without a component (unanchored_leaves) are left out of transitions.
    Stage 3 already rejects unknown components and undeclared entry points, so
    those two columns should stay at 0; they are here to prove it.
    """
    for run in run_folders(experiment):
        topology = Topology(item_definition(run))
        for threat, nodes in load_trees(run).items():
            paths, truncated = attack_paths(nodes)
            tree_leaves = leaves(nodes)
            transitions: set[tuple[Step, Step]] = set()
            for path in paths:
                anchored = [s for s in path if s[0] != NONE]
                transitions.update(zip(anchored, anchored[1:], strict=False))
            invalid = sorted(t for t in transitions if not topology.adjacent(t[0][0], t[1][0]))
            strict = [t for t in transitions if not topology.via_entry_point(t[0][0], t[1][0], t[1][1])]
            yield {
                **labels(experiment),
                "run": run.name,
                "threat_id": threat,
                "paths": len(paths),
                "paths_truncated": truncated,
                "leaves": len(tree_leaves),
                "unknown_components": sum(
                    1 for n in tree_leaves if n["component_id"] and n["component_id"] not in topology.components
                ),
                "undeclared_entry_points": sum(
                    1
                    for n in tree_leaves
                    if n["component_id"] in topology.components
                    and n["entry_point"]
                    and n["entry_point"] not in topology.components[n["component_id"]]
                ),
                "unanchored_leaves": sum(1 for n in tree_leaves if not n["component_id"]),
                "transitions": len(transitions),
                "invalid_transitions": len(invalid),
                "invalid_transitions_strict": len(strict),
                "invalid_examples": "; ".join(f"{a[0]} -> {b[0]} ({b[1]})" for a, b in invalid[:5]),
            }


# ------------------------------------------------------------------------ CLI

CHECKS = {
    "consistency": (consistency, CONSISTENCY_FIELDS),
    "hallucination": (hallucination, HALLUCINATION_FIELDS),
}


def write_csv(rows: Iterable[dict], fields: list[str], out: Path) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
            count += 1
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("check", choices=[*CHECKS, "all"])
    parser.add_argument(
        "--runs-root",
        type=Path,
        default=Path(__file__).resolve().parent / "runs",
        help="Folder searched for experiments (folders of run-NN). Default: generation/evaluation/runs",
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Folder for the CSVs. Default: %(default)s")
    args = parser.parse_args(argv)

    if not args.runs_root.is_dir():
        print(f"No such folder: {args.runs_root}", file=sys.stderr)
        return 1
    experiments = find_experiments(args.runs_root)
    if not experiments:
        print(f"No run-NN folders under {args.runs_root}", file=sys.stderr)
        return 1
    for name in CHECKS if args.check == "all" else [args.check]:
        measure, fields = CHECKS[name]
        out = args.out / f"{name}.csv"
        rows = write_csv((row for exp in experiments for row in measure(exp)), fields, out)
        print(f"{name}: {rows} rows from {len(experiments)} experiment(s) -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
