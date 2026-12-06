"""Four-configuration enrichment ablation (specification Section 11).

A: baseline. B: annotations and priority without the KEV trigger. B+: adds the
KEV trigger. C: adds relationship context plus a shadow counterfactual that is
computed but never applied.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from tara_maintenance.baseline import InputError, evaluate_changes, load_json
from tara_maintenance.enrichment import (
    Enrichment,
    kev_epss_only,
    load_enrichment as load_enrichment_inputs,
)

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "experiments" / "datasets" / "nvd-bbw"
ENRICHMENT = ROOT / "experiments" / "datasets" / "enrichment"
KEV_RETRIEVED = "2026-12-06"
KEV_PREVIOUS_RETRIEVED = "2022-04-01"


def load_enrichment(
    *,
    kev_previous: Path,
    kev: Path,
    epss: Path | None = None,
    attack_bundle: Path | None = None,
    cwe_capec: Path | None = None,
    capec_attack: Path | None = None,
    manifest: Path | None = None,
) -> Enrichment:
    enrichment = load_enrichment_inputs(
        {
            "kev_previous": kev_previous,
            "kev": kev,
            "epss": epss,
            "attack_bundle": attack_bundle,
            "cwe_capec": cwe_capec,
            "capec_attack": capec_attack,
        },
        retrieved_at=KEV_RETRIEVED,
        previous_retrieved_at=KEV_PREVIOUS_RETRIEVED,
        manifest_path=manifest,
    )
    if enrichment is None:
        raise InputError("The ablation requires at least the KEV snapshots")
    return enrichment


def _decisions(report: dict[str, Any]) -> dict[str, str]:
    return {
        item["change_id"]: item["decision"] for item in report["recommendations"]
    }


def _classes(report: dict[str, Any]) -> dict[str, str]:
    return {
        item["change_id"]: item.get("rationale_class")
        for item in report["recommendations"]
    }


def _delta(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    left_decisions, right_decisions = _decisions(left), _decisions(right)
    left_classes, right_classes = _classes(left), _classes(right)
    decision_changes = {
        key: {"from": left_decisions[key], "to": right_decisions[key]}
        for key in left_decisions
        if left_decisions.get(key) != right_decisions.get(key)
    }
    class_changes = {
        key: {"from": left_classes.get(key), "to": right_classes.get(key)}
        for key in left_classes
        if left_classes.get(key) is not None
        and left_classes.get(key) != right_classes.get(key)
    }
    return {
        "decision_changes": decision_changes,
        "rationale_class_changes": class_changes,
        "rationale_classes_added": sum(
            right_classes.get(key) is not None and left_classes.get(key) is None
            for key in right_classes
        ),
        "priority_changed": left.get("priority_order") != right.get("priority_order"),
    }


def _path_count(report: dict[str, Any]) -> int:
    return sum(
        len(
            (
                (item.get("evidence") or {})
                .get("enrichment", {})
                .get("relationship", {})
                or {}
            ).get("paths")
            or []
        )
        for item in report["recommendations"]
    )


def _coverage(
    changes: list[dict[str, Any]],
    enrichment: Enrichment,
    configurations: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    transitions: dict[str, str] = {}
    if enrichment.kev_previous and enrichment.kev_current:
        for change in changes:
            cve_id = change.get("cve_id")
            if not isinstance(cve_id, str):
                continue
            before = cve_id.upper() in enrichment.kev_previous.rows
            after = cve_id.upper() in enrichment.kev_current.rows
            if after and not before:
                transitions[cve_id] = "added"
            elif before and after:
                transitions[cve_id] = "present"
            elif before and not after:
                transitions[cve_id] = "removed"

    without_cwe = 0
    for item in configurations["C"]["recommendations"]:
        relationship = (
            (item.get("evidence") or {}).get("enrichment", {}).get("relationship")
        )
        if not relationship:
            continue
        without_cwe += int(relationship.get("counts", {}).get("cves_without_cwe", 0))

    return {
        "kev_transitions": transitions,
        "relationship_paths": {
            name: _path_count(report)
            for name, report in configurations.items()
        },
        "cves_without_cwe": without_cwe,
    }


def _shadow(report: dict[str, Any]) -> dict[str, Any]:
    """Count cases a relationship-based rule would have flipped to review."""

    cases = []
    for item in report["recommendations"]:
        relationship = (
            (item.get("evidence") or {}).get("enrichment", {}).get("relationship")
        )
        if not relationship or not relationship.get("paths"):
            continue
        if item["decision"] == "no_review":
            cases.append(
                {
                    "change_id": item["change_id"],
                    "current": "no_review",
                    "would_be": "review_required",
                    "paths": len(relationship["paths"]),
                }
            )
    return {"would_change": len(cases), "cases": cases}


def run_ablation(
    tara: dict[str, Any],
    architecture: dict[str, Any],
    changes_document: dict[str, Any],
    enrichment: Enrichment,
) -> dict[str, Any]:
    changes = changes_document["changes"]
    configuration_a = evaluate_changes(tara, architecture, changes_document)
    configuration_b = evaluate_changes(
        tara,
        architecture,
        changes_document,
        enrichment=kev_epss_only(enrichment, trigger=False),
    )
    configuration_b_plus = evaluate_changes(
        tara,
        architecture,
        changes_document,
        enrichment=kev_epss_only(enrichment, trigger=True),
    )
    configuration_c = evaluate_changes(
        tara, architecture, changes_document, enrichment=enrichment
    )
    configurations = {
        "A": configuration_a,
        "B": configuration_b,
        "B+": configuration_b_plus,
        "C": configuration_c,
    }

    return {
        "schema_version": "1.0",
        "inputs": {
            "kev_previous": enrichment.kev_previous.meta.as_dict()
            if enrichment.kev_previous else None,
            "kev_current": enrichment.kev_current.meta.as_dict()
            if enrichment.kev_current else None,
            "epss": {
                **enrichment.epss.meta.as_dict(),
                "score_date": enrichment.epss.score_date,
                "model_version": enrichment.epss.model_version,
            } if enrichment.epss else None,
            "attack": {
                **enrichment.attack.meta.as_dict(),
                "version": enrichment.attack.version,
            } if enrichment.attack else None,
            "cwe_capec": {
                **enrichment.cwe_capec.meta.as_dict(),
                "source_sha256": enrichment.cwe_capec.source_sha256,
                "version": enrichment.cwe_capec.source_version,
                "generated_by": enrichment.cwe_capec.generated_by,
            } if enrichment.cwe_capec else None,
            "capec_attack": {
                **enrichment.capec_attack.meta.as_dict(),
                "source_sha256": enrichment.capec_attack.source_sha256,
                "version": enrichment.capec_attack.source_version,
                "generated_by": enrichment.capec_attack.generated_by,
            } if enrichment.capec_attack else None,
        },
        "configurations": {
            name: {"decisions": _decisions(report), "summary": report["summary"]}
            for name, report in configurations.items()
        },
        "deltas": {
            "A_to_B": _delta(configuration_a, configuration_b),
            "B_to_Bplus": _delta(configuration_b, configuration_b_plus),
            "Bplus_to_C": _delta(configuration_b_plus, configuration_c),
        },
        "coverage": _coverage(changes, enrichment, configurations),
        "shadow": _shadow(configuration_c),
        "hypothesis": {
            "h0": "Bplus_to_C and shadow produce no decision change",
            "h0_holds": (
                not _delta(configuration_b_plus, configuration_c)["decision_changes"]
                and _shadow(configuration_c)["would_change"] == 0
            ),
            "note": "Eight records cannot support a general claim.",
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the enrichment ablation.")
    parser.add_argument("--config", required=True)
    parser.add_argument("--changes", default=str(DATASET / "changes.json"))
    parser.add_argument("--kev-previous", default=str(ENRICHMENT / "kev.previous.csv"))
    parser.add_argument("--kev", default=str(ENRICHMENT / "kev.csv"))
    parser.add_argument(
        "--epss", default=str(ENRICHMENT / "raw" / "epss_scores-current.csv.gz")
    )
    parser.add_argument("--attack-bundle", default=str(ENRICHMENT / "raw" / "enterprise-attack.json"))
    parser.add_argument("--cwe-capec", default=str(ENRICHMENT / "tables" / "cwe_capec.json"))
    parser.add_argument("--capec-attack", default=str(ENRICHMENT / "tables" / "capec_attack.json"))
    parser.add_argument("--enrichment-manifest", default=str(ENRICHMENT / "manifest.json"))
    parser.add_argument("--output")
    args = parser.parse_args(argv)

    config = load_json(args.config)
    tara = load_json(Path(config["tara_path"]))
    architecture = load_json(Path(config["architecture_path"]))
    changes = load_json(args.changes)
    enrichment = load_enrichment(
        kev_previous=Path(args.kev_previous),
        kev=Path(args.kev),
        epss=Path(args.epss),
        attack_bundle=Path(args.attack_bundle),
        cwe_capec=Path(args.cwe_capec),
        capec_attack=Path(args.capec_attack),
        manifest=Path(args.enrichment_manifest),
    )
    report = run_ablation(tara, architecture, changes, enrichment)
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
