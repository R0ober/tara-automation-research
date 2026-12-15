"""Score a maintenance report against annotated reference decisions."""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Sequence

DECISIONS = ("review_required", "no_review", "undecidable")


def load_reference(path: Path) -> dict[str, dict[str, Any]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    cases = payload.get("labels") or payload.get("reference") or []
    return {case["case_id"]: case for case in cases}


def tool_decisions(report: dict[str, Any], mapping: dict[str, str]) -> dict[str, str]:
    """Map the tool's vocabulary onto the protocol's three classes."""

    return {
        mapping[item["change_id"]]: (
            "undecidable" if item["decision"] == "unresolved" else item["decision"]
        )
        for item in report["recommendations"]
        if item["change_id"] in mapping
    }


def evidence_ok(report: dict[str, Any], mapping: dict[str, str]) -> dict[str, bool]:
    result = {}
    for item in report["recommendations"]:
        case = mapping.get(item["change_id"])
        if not case:
            continue
        evidence = item.get("evidence") or {}
        source = (evidence.get("source") or {}).get("name")
        anchored = any(
            evidence.get(key)
            for key in ("matched_components", "component", "existing_vulnerability_references")
        )
        result[case] = bool(source and anchored)
    return result


def metrics(pairs: list[tuple[str, str, str]], strict: bool) -> dict[str, Any]:
    """Recall over reference review cases; an abstention is a miss when strict."""

    tp = fn = abstained_positive = fp = tn = unresolved = 0
    for _, reference, tool in pairs:
        if tool == "undecidable":
            unresolved += 1
        if reference == "review_required":
            if tool == "review_required":
                tp += 1
            elif tool == "no_review":
                fn += 1
            else:
                abstained_positive += 1
        elif reference == "no_review":
            if tool == "review_required":
                fp += 1
            else:
                tn += 1
    denominator = tp + fn + (abstained_positive if strict else 0)
    return {
        "recall": tp / denominator if denominator else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
        "tp": tp, "fn": fn, "abstained_positive": abstained_positive,
        "fp": fp, "tn": tn,
        "unresolved": unresolved,
        "cases": len(pairs),
    }


def bootstrap(pairs, rounds: int = 2000, seed: int = 7) -> dict[str, list[float]]:
    rng = random.Random(seed)
    samples = {"strict_recall": [], "fpr": []}
    for _ in range(rounds):
        draw = [pairs[rng.randrange(len(pairs))] for _ in pairs]
        folded = metrics(draw, strict=True)
        if folded["recall"] is not None:
            samples["strict_recall"].append(folded["recall"])
        if folded["fpr"] is not None:
            samples["fpr"].append(folded["fpr"])
    def interval(values):
        if not values:
            return [None, None]
        values.sort()
        return [values[int(0.025 * len(values))], values[int(0.975 * len(values)) - 1]]
    return {name: interval(values) for name, values in samples.items()}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score a maintenance report.")
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--mapping", required=True, type=Path)
    parser.add_argument("--output-directory", type=Path, default=Path("experiments/datasets/evaluation/results"))
    args = parser.parse_args(argv)

    reference = load_reference(args.reference)
    report = json.loads(args.report.read_text(encoding="utf-8"))
    mapping_payload = json.loads(args.mapping.read_text(encoding="utf-8"))["mapping"]
    mapping = {item["change_id"]: item["case_id"] for item in mapping_payload}
    strata = {item["case_id"]: item["stratum"] for item in mapping_payload}

    tool = tool_decisions(report, mapping)
    evidence = evidence_ok(report, mapping)
    pairs = [
        (case_id, reference[case_id]["decision"], tool.get(case_id, "missing"))
        for case_id in reference
        if case_id in tool
    ]
    missing = sorted(set(reference) - set(tool))

    by_stratum: dict[str, Any] = {}
    for stratum in sorted(set(strata.values())):
        subset = [p for p in pairs if strata[p[0]] == stratum]
        by_stratum[stratum] = metrics(subset, strict=False)

    review_cases = [p for p in pairs if p[1] == "review_required"]
    supported = sum(1 for cid, _, _ in review_cases if evidence.get(cid))
    result = {
        "cases": len(pairs),
        "missing_predictions": missing,
        "overall": metrics(pairs, strict=False),
        "strict": metrics(pairs, strict=True),
        "bootstrap_95": bootstrap(pairs),
        "by_stratum": by_stratum,
        "evidence_support_rate": supported / len(review_cases) if review_cases else None,
        "confusion": {
            f"{ref}->{got}": count
            for (ref, got), count in sorted(Counter((p[1], p[2]) for p in pairs).items())
        },
    }

    args.output_directory.mkdir(parents=True, exist_ok=True)
    (args.output_directory / "metrics.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    lines = ["# Per-case comparison", "", "| case | stratum | reference | tool | error | evidence |", "| --- | --- | --- | --- | --- | --- |"]
    for case_id, ref, got in sorted(pairs):
        error = "none"
        if ref != got:
            if ref == "review_required" and got == "unresolved":
                error = "miss"
            elif ref == "review_required":
                error = "miss"
            elif ref == "no_review" and got == "review_required":
                error = "false_alarm"
            else:
                error = "wrong_resolution"
        lines.append(
            f"| {case_id} | {strata.get(case_id, '')} | {ref} | {got} | {error} | {'yes' if evidence.get(case_id) else 'no'} |"
        )
    (args.output_directory / "per-case.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("overall", "strict", "evidence_support_rate")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
