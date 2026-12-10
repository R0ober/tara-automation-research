#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import itertools
import json
from pathlib import Path

MAX_PATHS = 5000
NONE = "-"

Step = tuple[str, str]
Path_ = tuple[Step, ...]

HALLUCINATION_FIELDS = [
    "run",
    "threat_id",
    "paths",
    "paths_truncated",
    "leaves",
    "unknown_components",
    "undeclared_entry_points",
    "unanchored_leaves",
    "transitions",
    "invalid_transitions",
    "invalid_transitions_strict",
    "invalid_examples",
]

CONSISTENCY_FIELDS = [
    "threat_id",
    "run_a",
    "run_b",
    "path_jaccard",
    "step_jaccard",
    "paths_a",
    "paths_b",
    "paths_truncated",
]


def step(node: dict) -> Step:
    return (node.get("component_id") or NONE, node.get("entry_point") or NONE)


def attack_paths(nodes: list[dict]) -> tuple[list[Path_], bool]:
    children: dict[str | None, list[dict]] = {}
    for idx, node in enumerate(nodes):
        n = dict(node)
        n.setdefault("position", idx)
        n.setdefault("sequence_order", idx + 1)
        children.setdefault(n.get("parent_node_id"), []).append(n)
    for siblings in children.values():
        siblings.sort(key=lambda n: (n.get("sequence_order", 0), n.get("position", 0)))
    truncated = False

    def expand(node: dict, seen: frozenset[str]) -> list[Path_]:
        nonlocal truncated
        nid = node["node_id"]
        if nid in seen:
            return []
        seen = seen | {nid}
        kids = children.get(nid, [])
        if node.get("node_type") == "LEAF_EXPLOIT":
            return [(step(node),)]
        if node.get("node_type") == "AND_GATE":
            paths: list[Path_] = [()]
            for kid in kids:
                options = expand(kid, seen)
                if not options:
                    continue
                paths = [a + b for a, b in itertools.product(paths, options)]
                if len(paths) > MAX_PATHS:
                    paths, truncated = paths[:MAX_PATHS], True
            return [p for p in paths if p]
        paths = [p for kid in kids for p in expand(kid, seen)]
        if len(paths) > MAX_PATHS:
            paths, truncated = paths[:MAX_PATHS], True
        return paths

    roots = [n for n in nodes if n.get("parent_node_id") is None]
    paths = [p for root in roots for p in expand(root, frozenset())]
    return list(dict.fromkeys(paths)), truncated


def jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


class Topology:
    def __init__(self, item: dict) -> None:
        nested = item.get("item_definition") if isinstance(item.get("item_definition"), dict) else {}
        base = nested if any(k in nested for k in ("components", "connections", "interfaces")) else item
        self.components = {
            c["component_id"]: set(c.get("interfaces") or [])
            for c in base.get("components", [])
        }
        self.endpoints = {
            i["interface_id"]: set(i.get("endpoints") or [])
            for i in base.get("interfaces", [])
        }
        self.linked: set[frozenset[str]] = set()
        for conn in base.get("connections", []):
            pair = frozenset((conn.get("source_component"), conn.get("target_component")))
            if len(pair) == 2 and pair <= set(self.components):
                self.linked.add(pair)
        for members in self.endpoints.values():
            for a, b in itertools.combinations(sorted(members), 2):
                self.linked.add(frozenset((a, b)))
                
    def adjacent(self, a: str, b: str) -> bool:
        return a == b or frozenset((a, b)) in self.linked

    def via_entry_point(self, a: str, b: str, entry_point: str) -> bool:
        return a == b or {a, b} <= self.endpoints.get(entry_point, set())


def load_completed_trees(json_path: Path) -> dict[str, list[dict]]:
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    out: dict[str, list[dict]] = {}
    for sc in doc.get("threat_scenarios", []):
        if sc.get("tree_status") == "completed" and isinstance(sc.get("attack_tree"), dict):
            nodes = sc["attack_tree"].get("nodes") or []
            if nodes:
                out[sc["threat_id"]] = nodes
    return out


def evaluate_hallucination(
    runs: dict[str, dict[str, list[dict]]],
    item_def: dict,
) -> list[dict]:
    """Compute topological/interface hallucination metrics per run and threat_id."""
    topo = Topology(item_def)
    rows: list[dict] = []

    for run_name, trees in sorted(runs.items()):
        for threat_id, nodes in trees.items():
            paths, truncated = attack_paths(nodes)
            tree_leaves = [n for n in nodes if n.get("node_type") == "LEAF_EXPLOIT"]
            transitions: set[tuple[Step, Step]] = set()
            for path in paths:
                anchored = [s for s in path if s[0] != NONE]
                transitions.update(zip(anchored, anchored[1:], strict=False))
            invalid = sorted(t for t in transitions if not topo.adjacent(t[0][0], t[1][0]))
            strict = [t for t in transitions if not topo.via_entry_point(t[0][0], t[1][0], t[1][1])]
            rows.append(
                {
                    "run": run_name,
                    "threat_id": threat_id,
                    "paths": len(paths),
                    "paths_truncated": truncated,
                    "leaves": len(tree_leaves),
                    "unknown_components": sum(
                        1
                        for n in tree_leaves
                        if n.get("component_id") and n["component_id"] not in topo.components
                    ),
                    "undeclared_entry_points": sum(
                        1
                        for n in tree_leaves
                        if n.get("component_id") in topo.components
                        and n.get("entry_point")
                        and n["entry_point"] not in topo.components[n["component_id"]]
                    ),
                    "unanchored_leaves": sum(1 for n in tree_leaves if not n.get("component_id")),
                    "transitions": len(transitions),
                    "invalid_transitions": len(invalid),
                    "invalid_transitions_strict": len(strict),
                    "invalid_examples": "; ".join(f"{a[0]} -> {b[0]} ({b[1]})" for a, b in invalid[:5]),
                }
            )
    return rows


def evaluate_consistency(runs: dict[str, dict[str, list[dict]]]) -> list[dict]:
    """Compute pairwise path and step Jaccard consistency across runs for shared threats."""
    rows: list[dict] = []
    expanded = {
        run_name: {tid: attack_paths(nodes) for tid, nodes in trees.items()}
        for run_name, trees in runs.items()
    }
    threats = sorted({tid for trees in runs.values() for tid in trees})

    for tid in threats:
        having = [run_name for run_name in sorted(runs) if tid in runs[run_name]]
        for run_a, run_b in itertools.combinations(having, 2):
            paths_a, cut_a = expanded[run_a][tid]
            paths_b, cut_b = expanded[run_b][tid]
            steps_a = {step(n) for n in runs[run_a][tid] if n.get("node_type") == "LEAF_EXPLOIT"}
            steps_b = {step(n) for n in runs[run_b][tid] if n.get("node_type") == "LEAF_EXPLOIT"}
            rows.append(
                {
                    "threat_id": tid,
                    "run_a": run_a,
                    "run_b": run_b,
                    "path_jaccard": round(jaccard(set(paths_a), set(paths_b)), 4),
                    "step_jaccard": round(jaccard(steps_a, steps_b), 4),
                    "paths_a": len(paths_a),
                    "paths_b": len(paths_b),
                    "paths_truncated": cut_a or cut_b,
                }
            )
    return rows


def write_csv(rows: list[dict], fields: list[str], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate hallucination and consistency metrics.")
    parser.add_argument(
        "metric",
        choices=["hallucination", "consistency", "all"],
        default="all",
        nargs="?",
    )
    parser.add_argument("--item-def", type=Path, required=True)
    parser.add_argument("--jsons", type=Path, nargs="+", required=True)
    parser.add_argument("--out-dir", type=Path, default=Path("./eval_results"))
    args = parser.parse_args()

    item_def = json.loads(args.item_def.read_text(encoding="utf-8"))
    runs = {path.stem: load_completed_trees(path) for path in args.jsons}

    if args.metric in ("hallucination", "all"):
        h_rows = evaluate_hallucination(runs, item_def)
        h_out = args.out_dir / "hallucination.csv"
        write_csv(h_rows, HALLUCINATION_FIELDS, h_out)
        print(f"Wrote {len(h_rows)} hallucination rows -> {h_out}")

    if args.metric in ("consistency", "all"):
        c_rows = evaluate_consistency(runs)
        c_out = args.out_dir / "consistency.csv"
        write_csv(c_rows, CONSISTENCY_FIELDS, c_out)
        print(f"Wrote {len(c_rows)} consistency rows -> {c_out}")


if __name__ == "__main__":
    main()