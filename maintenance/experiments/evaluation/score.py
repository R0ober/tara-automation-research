"""Score a maintenance report against annotated reference decisions."""

from __future__ import annotations

import argparse
import json
import math
import random
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

DECISIONS = ("review_required", "no_review", "undecidable")


class ScoreError(ValueError):
    """The report cannot be scored with ambiguous or incomplete predictions."""



def load_reference(path: Path) -> dict[str, dict[str, Any]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ScoreError("Reference must be a JSON object")
    cases = payload.get("labels")
    if cases is None:
        cases = payload.get("reference", [])
    if not isinstance(cases, list):
        raise ScoreError("Reference requires a labels/reference array")
    reference = {}
    for case in cases:
        if not isinstance(case, dict):
            raise ScoreError("Reference entries must be objects")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or case_id in reference:
            raise ScoreError(f"Invalid or duplicate reference case: {case_id!r}")
        if case.get("decision") not in DECISIONS:
            raise ScoreError(f"Unknown reference decision for {case_id}: {case.get('decision')!r}")
        reference[case_id] = case
    return reference


def load_regression_ids(path: Path) -> set[str]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("changes"), list):
        raise ScoreError("Regression changes require a 'changes' array")
    result = set()
    for index, change in enumerate(payload["changes"]):
        if not isinstance(change, dict) or not isinstance(change.get("change_id"), str):
            raise ScoreError(f"Regression change {index} requires a change_id")
        result.add(change["change_id"])
    return result

def validate_mapping(
    mapping_payload: Any,
) -> tuple[dict[str, str], dict[str, str]]:
    if not isinstance(mapping_payload, list):
        raise ScoreError("Annotation mapping requires a 'mapping' array")
    mapping: dict[str, str] = {}
    strata: dict[str, str] = {}
    for index, item in enumerate(mapping_payload):
        if not isinstance(item, dict):
            raise ScoreError(f"Mapping entry {index} must be an object")
        case_id = item.get("case_id")
        change_id = item.get("change_id")
        stratum = item.get("stratum")
        if not all(isinstance(value, str) and value for value in (case_id, change_id, stratum)):
            raise ScoreError(f"Mapping entry {index} requires case_id, change_id and stratum")
        if case_id in strata:
            raise ScoreError(f"Duplicate mapping for case {case_id}")
        if change_id in mapping:
            raise ScoreError(f"Duplicate mapping for change_id {change_id}")
        mapping[change_id] = case_id
        strata[case_id] = stratum
    return mapping, strata



def tool_decisions(
    report: dict[str, Any], mapping: dict[str, str]
) -> tuple[dict[str, str], list[str]]:
    """Validate and map the tool's vocabulary onto the protocol's classes."""

    recommendations = report.get("recommendations")
    if not isinstance(recommendations, list):
        raise ScoreError("Report requires a 'recommendations' array")
    decisions: dict[str, str] = {}
    seen_change_ids: set[str] = set()
    extra_predictions: set[str] = set()
    for index, item in enumerate(recommendations):
        if not isinstance(item, dict):
            raise ScoreError(f"Recommendation {index} must be an object")
        change_id = item.get("change_id")
        if not isinstance(change_id, str) or not change_id:
            raise ScoreError(f"Recommendation {index} requires a change_id")
        if change_id in seen_change_ids:
            raise ScoreError(f"Duplicate prediction for change_id {change_id}")
        seen_change_ids.add(change_id)
        raw_decision = item.get("decision")
        decision = "undecidable" if raw_decision == "unresolved" else raw_decision
        if decision not in DECISIONS:
            raise ScoreError(
                f"Unknown decision {raw_decision!r} for change_id {change_id}"
            )
        case_id = mapping.get(change_id)
        if case_id is None:
            extra_predictions.add(change_id)
            continue
        if case_id in decisions:
            raise ScoreError(f"Duplicate prediction for case {case_id}")
        decisions[case_id] = decision
    return decisions, sorted(extra_predictions)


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


def wilson_interval(successes: int, total: int) -> list[float | None]:
    """Return a 95% Wilson score interval for a binomial proportion."""

    if not total:
        return [None, None]
    z = 1.959963984540054
    proportion = successes / total
    denominator = 1 + z * z / total
    centre = (proportion + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(
        proportion * (1 - proportion) / total + z * z / (4 * total * total)
    ) / denominator
    return [max(0.0, centre - margin), min(1.0, centre + margin)]


def metrics(pairs: list[tuple[str, str, str]], strict: bool) -> dict[str, Any]:
    """Recall over reference review cases; abstentions never count as TN."""

    tp = fn = abstained_positive = fp = tn = abstained_negative = unresolved = 0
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
            elif tool == "no_review":
                tn += 1
            else:
                abstained_negative += 1
    recall_denominator = tp + fn + (abstained_positive if strict else 0)
    fpr_denominator = fp + tn
    return {
        "recall": tp / recall_denominator if recall_denominator else None,
        "recall_wilson_95": wilson_interval(tp, recall_denominator),
        "fpr": fp / fpr_denominator if fpr_denominator else None,
        "fpr_wilson_95": wilson_interval(fp, fpr_denominator),
        "tp": tp,
        "fn": fn,
        "abstained_positive": abstained_positive,
        "fp": fp,
        "tn": tn,
        "abstained_negative": abstained_negative,
        "unresolved": unresolved,
        "unresolved_rate": unresolved / len(pairs) if pairs else None,
        "cases": len(pairs),
    }


def bootstrap(pairs, rounds: int = 2000, seed: int = 7) -> dict[str, Any]:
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


def score_report(
    reference: dict[str, dict[str, Any]],
    report: dict[str, Any],
    mapping_payload: list[dict[str, Any]],
    sample_groups: dict[str, str] | None = None,
) -> tuple[dict[str, Any], str]:
    mapping, strata = validate_mapping(mapping_payload)
    tool, extra_predictions = tool_decisions(report, mapping)
    missing = sorted(set(reference) - set(tool))
    if missing:
        raise ScoreError(f"Missing predictions for cases: {', '.join(missing)}")
    evidence = evidence_ok(report, mapping)
    pairs = [
        (case_id, reference[case_id]["decision"], tool[case_id])
        for case_id in reference
    ]
    if not pairs:
        raise ScoreError("Reference requires at least one case")

    by_stratum: dict[str, Any] = {}
    for stratum in sorted(set(strata.values())):
        subset = [p for p in pairs if strata[p[0]] == stratum]
        strict = metrics(subset, strict=True)
        predicted_review = [p for p in subset if p[2] == "review_required"]
        supported = sum(1 for cid, _, _ in predicted_review if evidence.get(cid))
        by_stratum[stratum] = {
            **metrics(subset, strict=False),
            "strict_recall": strict["recall"],
            "strict_recall_wilson_95": strict["recall_wilson_95"],
            "evidence_support_rate": (
                supported / len(predicted_review) if predicted_review else None
            ),
            "evidence_support_wilson_95": wilson_interval(
                supported, len(predicted_review)
            ),
            "predicted_review_required": len(predicted_review),
            "evidence_supported": supported,
        }

    predicted_review_cases = [p for p in pairs if p[2] == "review_required"]
    supported = sum(1 for cid, _, _ in predicted_review_cases if evidence.get(cid))
    result = {
        "cases": len(pairs),
        "missing_predictions": missing,
        "extra_predictions": extra_predictions,
        "overall": metrics(pairs, strict=False),
        "strict": metrics(pairs, strict=True),
        "bootstrap_95": bootstrap(pairs),
        "bootstrap": {
            "seed": 7,
            "rounds": 2000,
            "percentile_method": "zero-based ranks: floor(0.025*N) lower; ceil(0.975*N)-1 upper",
        },
        "by_stratum": by_stratum,
        "by_sample_group": {
            group: {
                "overall": metrics(
                    [p for p in pairs if sample_groups.get(p[0]) == group], strict=False
                ),
                "strict": metrics(
                    [p for p in pairs if sample_groups.get(p[0]) == group], strict=True
                ),
                "bootstrap_95": bootstrap(
                    [p for p in pairs if sample_groups.get(p[0]) == group]
                ),
            }
            for group in sorted(set((sample_groups or {}).values()))
        },
        "evidence_support_rate": (
            supported / len(predicted_review_cases) if predicted_review_cases else None
        ),
        "evidence_support_wilson_95": wilson_interval(
            supported, len(predicted_review_cases)
        ),
        "predicted_review_required": len(predicted_review_cases),
        "evidence_supported": supported,
        "confusion": {
            f"{ref}->{got}": count
            for (ref, got), count in sorted(Counter((p[1], p[2]) for p in pairs).items())
        },
    }

    lines = [
        "# Per-case comparison",
        "",
        "| case | stratum | reference | tool | error | abstention | evidence | note |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for case_id, ref, got in sorted(pairs):
        error = "none"
        if ref != got:
            if ref == "review_required":
                error = "miss"
            elif ref == "no_review" and got == "review_required":
                error = "false_alarm"
            else:
                error = "wrong_resolution"
        note = str(reference[case_id].get("note") or "")
        note = note.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {case_id} | {strata.get(case_id, '')} | {ref} | {got} | {error} | "
            f"{'yes' if got == 'undecidable' else 'no'} | "
            f"{'yes' if evidence.get(case_id) else 'no'} | {note} |"
        )
    return result, "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score a maintenance report.")
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--mapping", required=True, type=Path)
    parser.add_argument(
        "--regression-changes",
        type=Path,
        help="Frozen regression changes used to separate regression and new samples",
    )
    parser.add_argument("--output-directory", type=Path, default=Path("experiments/datasets/evaluation/results"))
    args = parser.parse_args(argv)

    try:
        reference = load_reference(args.reference)
        report = json.loads(args.report.read_text(encoding="utf-8"))
        mapping_document = json.loads(args.mapping.read_text(encoding="utf-8"))
        if not isinstance(mapping_document, dict):
            raise ScoreError("Annotation mapping must be a JSON object")
        mapping_payload = mapping_document.get("mapping")
        validate_mapping(mapping_payload)
        sample_groups = None
        if args.regression_changes:
            regression_ids = load_regression_ids(args.regression_changes)
            sample_groups = {
                item["case_id"]: "regression" if item["change_id"] in regression_ids else "new"
                for item in mapping_payload
            }
        result, per_case = score_report(
            reference, report, mapping_payload, sample_groups=sample_groups
        )
    except (ScoreError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    args.output_directory.mkdir(parents=True, exist_ok=True)
    (args.output_directory / "metrics.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    (args.output_directory / "per-case.md").write_text(per_case, encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("overall", "strict", "evidence_support_rate")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
