"""Evaluation of maintenance decisions against labeled synthetic datasets."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .baseline import InputError, evaluate_changes, load_json
from .config import PROJECT_ROOT, find_config_path, load_config, resolve_path

DECISIONS = {"review_required", "no_review", "unresolved"}


def evaluate_dataset(
    tara: dict[str, Any],
    architecture: dict[str, Any],
    dataset: dict[str, Any],
    changes_document: dict[str, Any] | None = None,
    *,
    inventory_mode: str = "open",
) -> dict[str, Any]:
    """Evaluate decision and structural-evidence metrics for a labeled dataset."""

    cases = dataset.get("cases")
    if not isinstance(cases, list) or not cases:
        raise InputError("Evaluation dataset requires a non-empty 'cases' array")
    external_changes = changes_document.get("changes") if changes_document else None
    if external_changes is not None and not isinstance(external_changes, list):
        raise InputError("External evaluation changes require a 'changes' array")
    external_ids = [
        change.get("change_id") for change in external_changes or [] if isinstance(change, dict)
    ]
    if len(external_ids) != len(set(external_ids)):
        raise InputError("External evaluation changes contain duplicate change_id values")
    by_id = {
        change.get("change_id"): change
        for change in external_changes or []
        if isinstance(change, dict)
    }
    normalized_cases = []
    for index, case in enumerate(cases):
        if not isinstance(case, dict):
            raise InputError(f"Evaluation case {index} must be an object")
        if case.get("expected_decision") not in DECISIONS:
            raise InputError(f"Evaluation case {index} has an invalid expected_decision")
        if external_changes is None:
            if not isinstance(case.get("change"), dict):
                raise InputError(f"Evaluation case {index} requires a change object")
            normalized_cases.append(case)
            continue
        change_id = case.get("change_id")
        if change_id not in by_id:
            raise InputError(f"Evaluation case {index} references an unknown change_id")
        normalized_cases.append({**case, "change": by_id[change_id]})
    cases = normalized_cases
    changes = [case["change"] for case in cases]

    report = evaluate_changes(
        tara,
        architecture,
        {"changes": changes},
        inventory_mode=inventory_mode,
    )
    predictions = {item["change_id"]: item for item in report["recommendations"]}
    results = []
    for case in cases:
        change_id = case["change"]["change_id"]
        prediction = predictions[change_id]
        expected = case["expected_decision"]
        actual = prediction["decision"]
        evidence_supported = _evidence_is_supported(
            prediction, case.get("expected_components", []), case["change"]
        )
        results.append(
            {
                "change_id": change_id,
                "expected_decision": expected,
                "actual_decision": actual,
                "correct": actual == expected,
                "evidence_supported": evidence_supported,
            }
        )

    true_positive = _count(results, "review_required", "review_required")
    false_negative = _count(results, "review_required", "no_review")
    false_positive = _count(results, "no_review", "review_required")
    true_negative = _count(results, "no_review", "no_review")
    unresolved = sum(item["actual_decision"] == "unresolved" for item in results)
    correct = sum(item["correct"] for item in results)
    evidence_supported = sum(item["evidence_supported"] for item in results)
    return {
        "dataset_id": dataset.get("dataset_id"),
        "synthetic": dataset.get("synthetic") is True,
        "summary": {
            "total": len(results),
            "correct": correct,
            "decision_accuracy": correct / len(results),
            "detection_recall": _ratio(true_positive, true_positive + false_negative),
            "false_positive_rate": _ratio(false_positive, false_positive + true_negative),
            "evidence_support_rate": evidence_supported / len(results),
            "unresolved": unresolved,
            "true_positive": true_positive,
            "false_negative": false_negative,
            "false_positive": false_positive,
            "true_negative": true_negative,
        },
        "cases": results,
    }


def _count(results: list[dict[str, Any]], expected: str, actual: str) -> int:
    return sum(
        item["expected_decision"] == expected and item["actual_decision"] == actual
        for item in results
    )


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _evidence_is_supported(
    prediction: dict[str, Any], expected_components: Any, change: dict[str, Any]
) -> bool:
    if not isinstance(expected_components, list):
        return False
    evidence = prediction.get("evidence", {})
    if not evidence.get("source", {}).get("name"):
        return False

    change_type = prediction["change_type"]
    decision = prediction["decision"]
    if change_type == "vulnerability":
        matched = {
            item["component_id"] for item in evidence.get("matched_components", [])
        }
        unresolved = evidence.get("unresolved_identifiers", {})
        unknown_components = set(unresolved.get("components", []))
        known_expected = set(expected_components) - unknown_components
        if matched != known_expected:
            return False
        if "configuration_evaluation" in evidence:
            return _configuration_evidence_is_supported(
                prediction, evidence, matched, change
            )
        if decision == "review_required":
            return bool(matched or evidence.get("excluded_software"))
        if decision == "no_review":
            return bool(
                evidence.get("existing_vulnerability_references")
                or evidence.get("excluded_software")
            )
        return not matched and bool(
            evidence.get("applicability_unknown")
            or unresolved.get("components")
            or unresolved.get("cpes")
        )

    if set(expected_components) - {prediction["component_id"]}:
        return False
    if decision == "review_required":
        return bool(evidence.get("changed_fields")) and evidence.get("before") != evidence.get(
            "after"
        )
    if decision == "no_review":
        return evidence.get("before") == evidence.get("after")
    return not evidence.get("related_attack_steps")


def _configuration_evidence_is_supported(
    prediction: dict[str, Any],
    evidence: dict[str, Any],
    matched: set[str],
    change: dict[str, Any],
) -> bool:
    evaluation = evidence.get("configuration_evaluation")
    if not isinstance(evaluation, dict):
        return False
    configurations = evaluation.get("configurations")
    if not isinstance(configurations, list):
        return False
    applicability = evidence.get("applicability")
    if applicability not in ("APPLICABLE", "NOT_APPLICABLE", "UNKNOWN"):
        return False
    if evidence.get("applicability_unknown") is not (applicability == "UNKNOWN"):
        return False
    if "cve_update" in change or "cve_update" in evidence:
        return _configuration_update_evidence_is_supported(
            prediction, evidence, matched, change, configurations, applicability
        )

    decision = prediction["decision"]
    if applicability == "UNKNOWN":
        if configurations and all(
            _configuration_is_negative(configuration) for configuration in configurations
        ):
            return False
        return decision == "unresolved" and not matched

    existing_references = evidence.get("existing_vulnerability_references")
    if applicability == "APPLICABLE":
        if not matched:
            return False
        if decision == "review_required":
            return True
        return decision == "no_review" and any(
            isinstance(reference, dict)
            and reference.get("target_component") in matched
            for reference in existing_references or []
        )

    if matched or not configurations:
        return False
    if not all(_configuration_is_negative(configuration) for configuration in configurations):
        return False
    if decision == "no_review":
        return True
    return decision == "review_required" and bool(existing_references)


def _configuration_update_evidence_is_supported(
    prediction: dict[str, Any],
    evidence: dict[str, Any],
    matched: set[str],
    change: dict[str, Any],
    configurations: list[Any],
    applicability: str,
) -> bool:
    if "cve_update" not in change or evidence.get("cve_update") != change["cve_update"]:
        return False
    # Imported lazily to avoid the nvd_update/baseline import cycle.
    from .nvd_update import validate_cve_update

    try:
        validate_cve_update(change)
    except (InputError, KeyError, TypeError, ValueError):
        return False

    existing_references = evidence.get("existing_vulnerability_references") or []
    if not isinstance(existing_references, list):
        return False
    on_target = any(
        isinstance(reference, dict) and reference.get("target_component") in matched
        for reference in existing_references
    )
    update = change["cve_update"]
    status_difference = next(
        (
            item
            for item in update["changes"]
            if item["field"] == "vulnerability_status"
        ),
        None,
    )
    rejection_transition = bool(
        status_difference
        and status_difference["before"] != "Rejected"
        and status_difference["after"] == "Rejected"
    )

    if applicability == "UNKNOWN":
        if matched or (
            configurations
            and all(_configuration_is_negative(configuration) for configuration in configurations)
        ):
            return False
    elif applicability == "APPLICABLE":
        if not matched:
            return False
    elif (
        matched
        or not configurations
        or not all(_configuration_is_negative(configuration) for configuration in configurations)
    ):
        return False

    rationale = prediction.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        return False
    normalized_rationale = rationale.lower()
    if rejection_transition and existing_references:
        expected_decision = "review_required"
        rationale_supported = "reject" in normalized_rationale and (
            "conflict" in normalized_rationale or "referenc" in normalized_rationale
        )
    elif applicability == "UNKNOWN":
        expected_decision = "unresolved"
        rationale_supported = "unknown" in normalized_rationale
    elif applicability == "NOT_APPLICABLE" and existing_references:
        expected_decision = "review_required"
        rationale_supported = "conflict" in normalized_rationale and (
            "not_applicable" in normalized_rationale
            or "not applicable" in normalized_rationale
            or "negative" in normalized_rationale
        )
    elif applicability == "APPLICABLE" and on_target:
        if update["change_class"] == "content_updated":
            expected_decision = "review_required"
            category_names = {
                "vulnerability_status": ("vulnerability status", "vulnerability_status"),
                "cvss": ("cvss",),
                "cisa": ("cisa",),
                "descriptions": ("description",),
                "configurations": ("configuration",),
            }
            rationale_supported = all(
                any(name in normalized_rationale for name in category_names[field])
                for field in update["changed_fields"]
                if field != "last_modified"
            )
        else:
            expected_decision = "no_review"
            rationale_supported = (
                "on-target" in normalized_rationale
                and "no content-triggered review" in normalized_rationale
            )
    elif applicability == "APPLICABLE":
        expected_decision = "review_required"
        rationale_supported = (
            "off-target" in normalized_rationale
            if existing_references
            else "new cve" in normalized_rationale
        )
    else:
        expected_decision = "no_review"
        rationale_supported = (
            "not_applicable" in normalized_rationale
            or "not applicable" in normalized_rationale
        ) and "no tara reference" in normalized_rationale
    return prediction["decision"] == expected_decision and rationale_supported


def _configuration_is_negative(configuration: Any) -> bool:
    if not isinstance(configuration, dict):
        return False
    result = configuration.get("result")
    if result == "FALSE":
        return True
    if (
        result != "TRUE"
        or configuration.get("vulnerable_witnesses")
        or not configuration.get("platform_witnesses")
    ):
        return False
    nodes = configuration.get("nodes")
    if not isinstance(nodes, list):
        return False
    for node in nodes:
        if not isinstance(node, dict) or not isinstance(node.get("rules"), list):
            return False
        for rule in node["rules"]:
            if not isinstance(rule, dict):
                return False
            if rule.get("vulnerable") and rule.get("result") != "FALSE":
                return False
    return True


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tara-maintenance-evaluate")
    parser.add_argument("--config", help="Maintenance configuration JSON")
    parser.add_argument("--dataset", required=True, help="Labeled evaluation dataset JSON")
    parser.add_argument("--changes", help="External converted changes referenced by change_id")
    parser.add_argument("--output", help="Write metrics JSON instead of using standard output")
    parser.add_argument(
        "--inventory-mode",
        choices=("open", "closed"),
        help="Inventory completeness assumption; overrides the config (default: open)",
    )
    args = parser.parse_args(argv)
    try:
        config_path = find_config_path(args.config)
        if not config_path:
            raise InputError("Evaluation requires --config or config/maintenance.json")
        config = load_config(config_path)
        missing = [
            field
            for field in ("tara_path", "architecture_path")
            if config.get(field) is None
        ]
        if missing:
            raise InputError(
                f"Evaluation config {config_path} requires non-null: {', '.join(missing)}"
            )
        tara_path = resolve_path(config["tara_path"], PROJECT_ROOT)
        architecture_path = resolve_path(config["architecture_path"], PROJECT_ROOT)
        dataset_path = resolve_path(args.dataset, Path.cwd())
        changes_document = (
            load_json(resolve_path(args.changes, Path.cwd())) if args.changes else None
        )
        result = evaluate_dataset(
            load_json(tara_path),
            load_json(architecture_path),
            load_json(dataset_path),
            changes_document,
            inventory_mode=args.inventory_mode or config.get("inventory_mode") or "open",
        )
        rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            output_path = resolve_path(args.output, Path.cwd())
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
    except (InputError, KeyError, OSError, UnicodeError) as exc:
        print(f"tara-maintenance-evaluate: {exc}", file=sys.stderr)
        return 2
    return 0


def entrypoint() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    entrypoint()
