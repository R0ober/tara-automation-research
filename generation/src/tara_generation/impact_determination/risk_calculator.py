"""Deterministic ISO/SAE 21434 Risk Determination Matrix."""

from __future__ import annotations

from tara_generation.impact_determination.impact_evaluator import (
    normalize_feasibility,
    normalize_impact,
)

# Deterministic (impact_severity, aggregated_feasibility) -> numeric (1..5) risk score.
RISK_MATRIX: dict[str, dict[str, int]] = {
    "Severe": {
        "High": 5,
        "Medium": 5,
        "Low": 4,
        "Very Low": 3,
    },
    "Major": {
        "High": 4,
        "Medium": 4,
        "Low": 3,
        "Very Low": 2,
    },
    "Moderate": {
        "High": 3,
        "Medium": 2,
        "Low": 2,
        "Very Low": 1,
    },
    "Negligible": {
        "High": 1,
        "Medium": 1,
        "Low": 1,
        "Very Low": 1,
    },
}


def calculate_iso_risk(
    feasibility: str | None,
    impact_severity: str | None,
    *,
    has_damage_link: bool = True,
) -> dict[str, object]:
    """Deterministically computes reference-shaped ISO 21434 risk determination."""
    norm_feas = normalize_feasibility(feasibility)
    norm_imp = normalize_impact(impact_severity)

    if not has_damage_link:
        return {
            "overall_impact_rating": None,
            "aggregated_attack_feasibility": norm_feas,
            "minimum_attack_potential_score": None,
            "inherent_risk_value": None,
            "inherent_risk_level": None,
            "risk_determination_rationale": (
                "No linked damage scenario in threat scenario; inherent risk remains open."
            ),
        }

    if not norm_imp or not norm_feas:
        return {
            "overall_impact_rating": norm_imp,
            "aggregated_attack_feasibility": norm_feas,
            "minimum_attack_potential_score": None,
            "inherent_risk_value": None,
            "inherent_risk_level": None,
            "risk_determination_rationale": (
                f"Incomplete rating inputs (impact={norm_imp}, feasibility={norm_feas}); inherent risk open."
            ),
        }

    score = RISK_MATRIX.get(norm_imp, {}).get(norm_feas)
    if score is None:
        return {
            "overall_impact_rating": norm_imp,
            "aggregated_attack_feasibility": norm_feas,
            "minimum_attack_potential_score": None,
            "inherent_risk_value": None,
            "inherent_risk_level": None,
            "risk_determination_rationale": "Rating outside deterministic ISO risk matrix.",
        }

    level_str = f"{score} / 5"
    return {
        "overall_impact_rating": norm_imp,
        "aggregated_attack_feasibility": norm_feas,
        "minimum_attack_potential_score": None,
        "inherent_risk_value": score,
        "inherent_risk_level": level_str,
        "risk_determination_rationale": (
            f"Deterministic ISO matrix lookup: impact={norm_imp}, feasibility={norm_feas} -> {level_str}."
        ),
    }